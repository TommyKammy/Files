import crypto from 'node:crypto';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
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

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_draflow';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function headersFor(
  tenantId: string,
  userId: string,
  extra?: Record<string, string>
): Record<string, string> {
  return {
    'X-Oltp-Tenant-Id': tenantId,
    'X-Oltp-User-Id': userId,
    'Content-Type': 'application/json',
    ...(extra ?? {}),
  };
}

function buildRule(input: {
  id: string;
  revision: number;
  classificationEq?: string;
  minDlpMatches?: number;
}) {
  return {
    schema: RULE_SCHEMA,
    schemaVersion: 1,
    id: input.id,
    revision: input.revision,
    semanticsVersion: SEMANTICS_STRICT_1,
    title: `Rule ${input.id} r${input.revision}`,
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
        { field: 'classification', op: 'eq', value: input.classificationEq ?? 'confidential' },
        { field: 'dlpMatchCount', op: 'gte', value: input.minDlpMatches ?? 1 },
      ],
    },
  };
}

describe.skipIf(!ADMIN_URL)(
  'Phase 3 Issue 3.2: Draflow Governance Automation, Approval Binding, & Host Commit (PG + FORCE RLS)',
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
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('enforces end-to-end rules, human approval, receipt binding, revision pinning, cancel/commit race serialization, idempotency, and FORCE RLS', async () => {
      const tenantA = `tenant-df-a-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-df-b-${crypto.randomUUID().slice(0, 8)}`;
      const sysAdminA = 'u-df-sysadmin-a';
      const secAdminA = 'u-df-secadmin-a';
      const editorA = 'u-df-editor-a';
      const otherMemberA = 'u-df-member-a';
      const sysAdminB = 'u-df-sysadmin-b';

      let srcFolderId = '';
      let destFolderId = '';
      let quarantineFolderId = '';
      const fileShareId = crypto.randomUUID();
      const fileMoveId = crypto.randomUUID();
      const fileTagId = crypto.randomUUID();
      const fileQuarantineId = crypto.randomUUID();
      const fileRaceId = crypto.randomUUID();
      const filePinId = crypto.randomUUID();
      const fileRejectId = crypto.randomUUID();
      const fileRevokeId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantA, name: 'Draflow Org A', slug: tenantA })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: sysAdminA,
              tenant_id: tenantA,
              email: 'sysadmin@dfa.test',
              display_name: 'Sys Admin',
              role: 'sys_admin',
              user_type: 'member',
            },
            {
              id: secAdminA,
              tenant_id: tenantA,
              email: 'secadmin@dfa.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
            },
            {
              id: editorA,
              tenant_id: tenantA,
              email: 'editor@dfa.test',
              display_name: 'Editor',
              role: 'member',
              user_type: 'member',
            },
            {
              id: otherMemberA,
              tenant_id: tenantA,
              email: 'member@dfa.test',
              display_name: 'Other Member',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const src = await createFolder(tx, {
          tenantId: tenantA,
          actorId: editorA,
          actorEmail: 'editor@dfa.test',
          parentId: null,
          name: 'Source',
          classification: 'internal',
        });
        srcFolderId = src.folderId;

        const dest = await createFolder(tx, {
          tenantId: tenantA,
          actorId: editorA,
          actorEmail: 'editor@dfa.test',
          parentId: null,
          name: 'Destination',
          classification: 'internal',
        });
        destFolderId = dest.folderId;

        const quar = await createFolder(tx, {
          tenantId: tenantA,
          actorId: secAdminA,
          actorEmail: 'secadmin@dfa.test',
          parentId: null,
          name: 'Quarantine',
          classification: 'confidential',
        });
        quarantineFolderId = quar.folderId;

        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: srcFolderId,
            grantee_type: 'user',
            grantee_id: sysAdminA,
            role: 'co_owner',
            granted_by: editorA,
          })
          .execute();

        const seedFiles = [
          { id: fileShareId, name: 'contract.pdf', classification: 'confidential' as const },
          { id: fileMoveId, name: 'movespec.docx', classification: 'confidential' as const },
          { id: fileTagId, name: 'tagged.xlsx', classification: 'internal' as const },
          { id: fileQuarantineId, name: 'leak.csv', classification: 'internal' as const },
          { id: fileRaceId, name: 'race.pdf', classification: 'confidential' as const },
          { id: filePinId, name: 'pinned.pdf', classification: 'confidential' as const },
          { id: fileRejectId, name: 'rejected.pdf', classification: 'confidential' as const },
          { id: fileRevokeId, name: 'revoked.pdf', classification: 'confidential' as const },
        ];
        await tx
          .insertInto('files')
          .values(
            seedFiles.map((f) => ({
              id: f.id,
              tenant_id: tenantA,
              folder_id: srcFolderId,
              name: f.name,
              extension: f.name.split('.').pop() ?? 'bin',
              mime_type: 'application/octet-stream',
              size_bytes: '1024',
              upload_state: 'active' as const,
              classification: f.classification,
              current_version_id: null,
              version: '1',
              created_by: editorA,
              updated_by: editorA,
              deleted_at: null,
            }))
          )
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantB, name: 'Draflow Org B', slug: tenantB })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: sysAdminB,
            tenant_id: tenantB,
            email: 'sysadmin@dfb.test',
            display_name: 'Sys Admin B',
            role: 'sys_admin',
            user_type: 'member',
          })
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      // Publish rule r1 & workflow r1 for share_requested, dlp.scan_completed, uploaded
      const pubRuleR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ rule: buildRule({ id: 'gov-rule', revision: 1 }) }),
        })
      );
      expect(pubRuleR1.status).toBe(201);

      // Duplicate immutable revision -> 409
      const dupRuleR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ rule: buildRule({ id: 'gov-rule', revision: 1 }) }),
        })
      );
      expect(dupRuleR1.status).toBe(409);

      // Member cannot publish rule -> 403
      const memberPubRule = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenantA, editorA),
          body: JSON.stringify({ rule: buildRule({ id: 'gov-rule', revision: 9 }) }),
        })
      );
      expect(memberPubRule.status).toBe(403);

      const wfShareR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            definitionId: 'wf-share',
            revision: 1,
            name: 'Share Approval v1',
            triggerEvent: 'file.share_requested',
            pinnedRuleId: 'gov-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-share',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(wfShareR1.status).toBe(201);

      const wfDlpR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            definitionId: 'wf-dlp',
            revision: 1,
            name: 'DLP Quarantine v1',
            triggerEvent: 'dlp.scan_completed',
            pinnedRuleId: 'gov-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-dlp',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(wfDlpR1.status).toBe(201);

      const wfUploadR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            definitionId: 'wf-upload',
            revision: 1,
            name: 'Upload Tag/Move v1',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'gov-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-upload',
            approvalPolicyRevision: 1,
            autoCommitWhenUnmatched: true,
          }),
        })
      );
      expect(wfUploadR1.status).toBe(201);

      // T1: Trigger share_allow -> pending_approval -> business table untouched -> approve -> committed
      const trigShare = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'share-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileShareId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner', expiresInHours: 48 },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigShare.status).toBe(201);
      const shareBundle = (await trigShare.json()) as {
        operation: { id: string; status: string; definitionRevision: number };
        run: { status: string; ruleEvidence: { matched: boolean } };
        approval: { id: string; status: string; policyRevision: number };
      };
      expect(shareBundle.operation.status).toBe('pending_approval');
      expect(shareBundle.run.status).toBe('waiting_approval');
      expect(shareBundle.run.ruleEvidence.matched).toBe(true);

      // Before approval, file_share_grants MUST be empty
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const grants = await tx
          .selectFrom('file_share_grants')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileShareId)
          .execute();
        expect(grants).toHaveLength(0);
      });

      // T5: Idempotent replay returns 200 with zero duplicate approvals; different payload -> 409
      const replayShare = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'share-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileShareId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner', expiresInHours: 48 },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(replayShare.status).toBe(200);
      expect(((await replayShare.json()) as { replayed?: boolean }).replayed).toBe(true);

      const conflictShare = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'share-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileShareId,
            purpose: 'share_allow',
            actionPayload: { scope: 'internal_link' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(conflictShare.status).toBe(409);
      expect(((await conflictShare.json()) as { code?: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      // T6: Tenant B sys_admin cannot view/decide/cancel Tenant A operation (FORCE RLS)
      const crossView = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/operations/${shareBundle.operation.id}`, {
          headers: headersFor(tenantB, sysAdminB),
        })
      );
      expect(crossView.status).toBe(404);
      const crossApprove = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${shareBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenantB, sysAdminB),
            body: JSON.stringify({ decision: 'approved' }),
          }
        )
      );
      expect(crossApprove.status).toBe(404);

      // Non-admin member cannot approve -> 403
      const memberApprove = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${shareBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenantA, otherMemberA),
            body: JSON.stringify({ decision: 'approved' }),
          }
        )
      );
      expect(memberApprove.status).toBe(403);

      // Sec Admin approves -> Draflow resumes -> host commits file_share_grants + audit + outbox + distinct timeline entries
      const approveShare = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${shareBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenantA, secAdminA),
            body: JSON.stringify({ decision: 'approved' }),
          }
        )
      );
      expect(approveShare.status).toBe(200);
      const approvedShareBody = (await approveShare.json()) as {
        operation: { status: string; committedAt: string | null };
        run: { status: string };
        approval: { status: string; receiptDigest: string };
      };
      expect(approvedShareBody.operation.status).toBe('committed');
      expect(approvedShareBody.run.status).toBe('succeeded');
      expect(approvedShareBody.approval.receiptDigest).toMatch(/^[0-9a-f]{64}$/);

      // Cannot cancel an already committed operation -> 409
      const cancelCommitted = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/operations/${shareBundle.operation.id}/cancel`,
          { method: 'POST', headers: headersFor(tenantA, editorA) }
        )
      );
      expect(cancelCommitted.status).toBe(409);
      expect(((await cancelCommitted.json()) as { code?: string }).code).toBe(
        'OPERATION_ALREADY_COMMITTED'
      );

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const grants = await tx
          .selectFrom('file_share_grants')
          .select(['scope', 'approved_by', 'operation_id'])
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileShareId)
          .execute();
        expect(grants).toEqual([
          {
            scope: 'external_partner',
            approved_by: secAdminA,
            operation_id: shareBundle.operation.id,
          },
        ]);

        const timelineTypes = await tx
          .selectFrom('timeline_entries')
          .select('event_type')
          .where('tenant_id', '=', tenantA)
          .where('item_id', '=', fileShareId)
          .execute();
        expect(timelineTypes.map((r) => r.event_type)).toEqual(
          expect.arrayContaining([
            'governance.approval_requested',
            'governance.approval_decided',
            'governance.operation_committed',
          ])
        );

        const outboxRows = await tx
          .selectFrom('outbox_events')
          .select(['event_type', 'sink'])
          .where('tenant_id', '=', tenantA)
          .where('operation_id', 'like', `${shareBundle.operation.id}:%`)
          .execute();
        expect(outboxRows.map((r) => r.event_type)).toEqual(
          expect.arrayContaining([
            'governance.approval.requested',
            'governance.operation.committed',
          ])
        );
      });

      // T1b: move, tag (unmatched auto-commit), and dlp quarantine
      const trigMove = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'move-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: fileMoveId,
            purpose: 'move',
            actionPayload: { targetFolderId: destFolderId },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigMove.status).toBe(201);
      const moveBundle = (await trigMove.json()) as {
        approval: { id: string };
      };
      const approveMove = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${moveBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(approveMove.status).toBe(200);
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const f = await tx
          .selectFrom('files')
          .select(['folder_id', 'version'])
          .where('tenant_id', '=', tenantA)
          .where('id', '=', fileMoveId)
          .executeTakeFirstOrThrow();
        expect(f.folder_id).toBe(destFolderId);
        expect(String(f.version)).toBe('2');
      });

      // Tag with unmatched rule -> autoCommitWhenUnmatched commits immediately
      const trigTag = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'tag-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: fileTagId,
            purpose: 'tag',
            actionPayload: { tags: ['reviewed', 'internal_ok'] },
            eventFacts: { classification: 'internal', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigTag.status).toBe(201);
      const tagBody = (await trigTag.json()) as {
        operation: { status: string };
        approval: unknown;
      };
      expect(tagBody.operation.status).toBe('committed');
      expect(tagBody.approval).toBeNull();
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const tagRows = await tx
          .selectFrom('file_tags')
          .select('tag')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileTagId)
          .execute();
        expect(tagRows.map((r) => r.tag).sort()).toEqual(['internal_ok', 'reviewed']);
      });

      // Quarantine via dlp.scan_completed
      const trigQuar = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, sysAdminA, { 'Idempotency-Key': 'quar-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'dlp.scan_completed',
            targetFileId: fileQuarantineId,
            purpose: 'quarantine',
            actionPayload: { targetFolderId: quarantineFolderId, reasonCode: 'DLP_PII_DETECTED' },
            eventFacts: { classification: 'internal', dlpMatchCount: 3 },
          }),
        })
      );
      expect(trigQuar.status).toBe(201);
      const quarBundle = (await trigQuar.json()) as { approval: { id: string } };

      // Self-approval by sysAdminA MUST be denied (403 SELF_APPROVAL_FORBIDDEN) with committed audit log
      const selfApprove = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${quarBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, sysAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(selfApprove.status).toBe(403);
      expect(((await selfApprove.json()) as { code?: string }).code).toBe(
        'SELF_APPROVAL_FORBIDDEN'
      );
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const deniedAudit = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status'])
          .where('tenant_id', '=', tenantA)
          .where('actor_id', '=', sysAdminA)
          .where('action', '=', 'governance.approval.denied')
          .executeTakeFirst();
        expect(deniedAudit).toEqual({ action: 'governance.approval.denied', status: 'blocked' });
      });

      const secApproveQuar = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${quarBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(secApproveQuar.status).toBe(200);
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const f = await tx
          .selectFrom('files')
          .select(['classification', 'folder_id'])
          .where('tenant_id', '=', tenantA)
          .where('id', '=', fileQuarantineId)
          .executeTakeFirstOrThrow();
        expect(f.classification).toBe('confidential');
        expect(f.folder_id).toBe(quarantineFolderId);
      });

      // T2: Revision pinning — start run on rev 1, publish rev 2, resume rev 1 cleanly
      const trigPinR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'pin-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: filePinId,
            purpose: 'share_allow',
            actionPayload: { scope: 'company_read' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigPinR1.status).toBe(201);
      const pinBundleR1 = (await trigPinR1.json()) as {
        operation: { id: string; definitionRevision: number };
        approval: { id: string; policyRevision: number };
      };
      expect(pinBundleR1.operation.definitionRevision).toBe(1);
      expect(pinBundleR1.approval.policyRevision).toBe(1);

      // Publish rule r2 & workflow r2 (policyRevision: 2)
      expect(
        (
          await app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/rules', {
              method: 'POST',
              headers: headersFor(tenantA, secAdminA),
              body: JSON.stringify({ rule: buildRule({ id: 'gov-rule', revision: 2, minDlpMatches: 5 }) }),
            })
          )
        ).status
      ).toBe(201);
      expect(
        (
          await app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
              method: 'POST',
              headers: headersFor(tenantA, secAdminA),
              body: JSON.stringify({
                definitionId: 'wf-share',
                revision: 2,
                name: 'Share Approval v2',
                triggerEvent: 'file.share_requested',
                pinnedRuleId: 'gov-rule',
                pinnedRuleRevision: 2,
                approvalPolicyId: 'pol-share',
                approvalPolicyRevision: 2,
              }),
            })
          )
        ).status
      ).toBe(201);

      // T3a: Bump target file version before approval -> host refuses commit (TARGET_VERSION_MISMATCH)
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('files')
          .set({ version: '2' })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', filePinId)
          .execute();
      });

      const approveStaleVer = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${pinBundleR1.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(approveStaleVer.status).toBe(200);
      const staleVerBody = (await approveStaleVer.json()) as {
        operation: { status: string; definitionRevision: number; failureCode: string };
        approval: { policyRevision: number };
      };
      expect(staleVerBody.operation.definitionRevision).toBe(1);
      expect(staleVerBody.approval.policyRevision).toBe(1);
      expect(staleVerBody.operation.status).toBe('refused');
      expect(staleVerBody.operation.failureCode).toBe('TARGET_VERSION_MISMATCH');

      // New trigger picks up rev 2
      const trigRev2 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'pin-op-2' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileRaceId,
            purpose: 'share_allow',
            actionPayload: { scope: 'company_read' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigRev2.status).toBe(201);
      const raceBundle = (await trigRev2.json()) as {
        operation: { id: string; definitionRevision: number };
        approval: { id: string; policyRevision: number };
      };
      expect(raceBundle.operation.definitionRevision).toBe(2);
      expect(raceBundle.approval.policyRevision).toBe(2);

      // T4: Concurrent approve vs cancel race -> row-lock serialized: exactly one 200, one 409
      const [raceApprove, raceCancel] = await Promise.all([
        app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${raceBundle.approval.id}/decide`, {
            method: 'POST',
            headers: headersFor(tenantA, secAdminA),
            body: JSON.stringify({ decision: 'approved' }),
          })
        ),
        app.fetch(
          new Request(`http://127.0.0.1/v1/oltp/governance/operations/${raceBundle.operation.id}/cancel`, {
            method: 'POST',
            headers: headersFor(tenantA, editorA),
          })
        ),
      ]);
      const statuses = [raceApprove.status, raceCancel.status].sort();
      expect(statuses).toEqual([200, 409]);

      // T7: Rejected with reason 'returned' leaves business state untouched
      const trigReject = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'reject-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileRejectId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigReject.status).toBe(201);
      const rejectBundle = (await trigReject.json()) as {
        operation: { id: string };
        approval: { id: string };
      };
      const rejectRes = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${rejectBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'rejected', reason: 'returned' }),
        })
      );
      expect(rejectRes.status).toBe(200);
      const rejectBody = (await rejectRes.json()) as {
        operation: { status: string; failureCode: string };
      };
      expect(rejectBody.operation.status).toBe('rejected');
      expect(rejectBody.operation.failureCode).toBe('RETURNED');

      // T3b: Expired approval returns 409 APPROVAL_EXPIRED and persists expired state
      const trigExpire = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'expire-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileRejectId,
            purpose: 'share_allow',
            actionPayload: { scope: 'internal_link' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigExpire.status).toBe(201);
      const expireBundle = (await trigExpire.json()) as { approval: { id: string } };
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('governance_approval_requests')
          .set({ expires_at: new Date(Date.now() - 60_000) })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', expireBundle.approval.id)
          .execute();
      });
      const expiredDecide = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${expireBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(expiredDecide.status).toBe(409);
      expect(((await expiredDecide.json()) as { code?: string }).code).toBe('APPROVAL_EXPIRED');

      // T5b & T3c: Requester permission revoked before approval refuses commit + blocks GET operation (403)
      const trigRevoke = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'revoke-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: fileRevokeId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner' },
            eventFacts: { classification: 'confidential', dlpMatchCount: 0 },
          }),
        })
      );
      expect(trigRevoke.status).toBe(201);
      const revokeBundle = (await trigRevoke.json()) as { approval: { id: string } };

      // GET /v1/oltp/governance/approvals: allowed for secAdminA, denied for non-admin member
      const listApprovalsAdmin = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/approvals?status=pending', {
          headers: headersFor(tenantA, secAdminA),
        })
      );
      expect(listApprovalsAdmin.status).toBe(200);
      const listApprovalsBody = (await listApprovalsAdmin.json()) as {
        approvals: Array<{ id: string }>;
      };
      expect(listApprovalsBody.approvals.some((a) => a.id === revokeBundle.approval.id)).toBe(true);

      const listApprovalsMember = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/approvals', {
          headers: headersFor(tenantA, otherMemberA),
        })
      );
      expect(listApprovalsMember.status).toBe(403);

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', tenantA)
          .where('target_id', '=', srcFolderId)
          .where('grantee_id', '=', editorA)
          .execute();
      });

      const approveAfterRevoke = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/approvals/${revokeBundle.approval.id}/decide`, {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ decision: 'approved' }),
        })
      );
      expect(approveAfterRevoke.status).toBe(200);
      const revokedCommitBody = (await approveAfterRevoke.json()) as {
        operation: { status: string; failureCode: string };
      };
      expect(revokedCommitBody.operation.status).toBe('refused');
      expect(revokedCommitBody.operation.failureCode).toBe('REQUESTER_AUTHZ_REVOKED');
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const grants = await tx
          .selectFrom('file_share_grants')
          .select('id')
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileRevokeId)
          .execute();
        expect(grants).toHaveLength(0);
      });

      const revokedGet = await app.fetch(
        new Request(`http://127.0.0.1/v1/oltp/governance/operations/${shareBundle.operation.id}`, {
          headers: headersFor(tenantA, editorA),
        })
      );
      expect(revokedGet.status).toBe(403);
    });
  }
);
