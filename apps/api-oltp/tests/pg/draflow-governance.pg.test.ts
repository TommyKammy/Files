import crypto from 'node:crypto';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
import type { KyselyPlugin } from 'kysely';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
let forceResumeResult: 'no_wait' | 'wrong_op_id' | null = null;
vi.mock('../../src/domain/draflow-governance.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/domain/draflow-governance.js')>();
  return {
    ...actual,
    runDraflowStep: async (...args: Parameters<typeof actual.runDraflowStep>) => {
      const res = await actual.runDraflowStep(...args);
      const opts = args[0] as { checkpoint?: unknown } | undefined;
      if (forceResumeResult && opts?.checkpoint) {
        const mode = forceResumeResult;
        forceResumeResult = null;
        if (mode === 'no_wait') {
          return {
            runResult: { status: 'completed', output: {} },
            waitKind: null,
            approvalWait: null,
            commandWait: null,
            checkpoint: null,
          } as unknown as Awaited<ReturnType<typeof actual.runDraflowStep>>;
        }
        return {
          ...res,
          commandWait: res.commandWait
            ? { ...res.commandWait, operationId: 'wrong-op-id' }
            : res.commandWait,
        };
      }
      return res;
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
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { buildGovernanceWorkflowDefinition } from '../../src/domain/draflow-governance.js';
import {
  cancelGovernanceOperation,
  decideGovernanceApproval,
  getGovernanceOperation,
  listGovernanceRules,
  listGovernanceWorkflows,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  triggerGovernanceEvent,
} from '../../src/repositories/draflow-governance-repository.js';
import { APPROVAL_NODE_TYPE } from '@draflow/human-task';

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
          .insertInto('tenant_policies')
          .values({ tenant_id: tenantA })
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

      // Publish classification-only rule for user-triggered file.uploaded (untrusted callers cannot supply dlpMatchCount)
      const pubUploadRule = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            rule: {
              schema: RULE_SCHEMA,
              schemaVersion: 1,
              id: 'upload-cls-rule',
              revision: 1,
              semanticsVersion: SEMANTICS_STRICT_1,
              title: 'Require approval for confidential uploads',
              inputSchema: {
                id: 'upload-cls-input',
                revision: 1,
                fields: {
                  classification: { type: 'string', required: true, nullable: false },
                },
              },
              when: { field: 'classification', op: 'eq', value: 'confidential' },
            },
          }),
        })
      );
      expect(pubUploadRule.status).toBe(201);

      const wfUploadR1 = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            definitionId: 'wf-upload',
            revision: 1,
            name: 'Upload Tag/Move v1',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'upload-cls-rule',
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
            eventFacts: { classification: 'confidential' },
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
            eventFacts: { classification: 'confidential' },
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
            eventFacts: { classification: 'confidential' },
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
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
      // Seed file_objects at version 1 to verify metadata-only moves/tags preserve the mapping.
      const moveSha = 'a'.repeat(64);
      const tagSha = 'b'.repeat(64);
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('file_objects')
          .values([
            {
              tenant_id: tenantA,
              file_id: fileMoveId,
              file_version: '1',
              object_key: `${tenantA}/movespec.docx`,
              content_sha256: moveSha,
              size_bytes: '1234',
              created_by: editorA,
            },
            {
              tenant_id: tenantA,
              file_id: fileTagId,
              file_version: '1',
              object_key: `${tenantA}/tagged.xlsx`,
              content_sha256: tagSha,
              size_bytes: '5678',
              created_by: editorA,
            },
          ])
          .execute();
      });

      const trigMove = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'move-op-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: fileMoveId,
            purpose: 'move',
            actionPayload: { targetFolderId: destFolderId },
            eventFacts: { classification: 'confidential' },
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
        const carried = await tx
          .selectFrom('file_objects')
          .select(['object_key', 'content_sha256', 'size_bytes'])
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileMoveId)
          .where('file_version', '=', '2')
          .executeTakeFirstOrThrow();
        expect(carried.object_key).toBe(`${tenantA}/movespec.docx`);
        expect(carried.content_sha256).toBe(moveSha);
        expect(String(carried.size_bytes)).toBe('1234');
        const moveSyncEv = await tx
          .selectFrom('sync_changes')
          .select(['action', 'entity_id', 'folder_id'])
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', fileMoveId)
          .where('action', '=', 'file.updated')
          .executeTakeFirst();
        expect(moveSyncEv).toEqual({
          action: 'file.updated',
          entity_id: fileMoveId,
          folder_id: destFolderId,
        });
      });

      // Same-folder governance move also publishes a `file.updated` sync event so sync
      // clients learn of the incremented version without an authz_epoch reset.
      const trigSameFolderMove = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenantA, editorA, { 'Idempotency-Key': 'move-same-folder-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: fileMoveId,
            purpose: 'move',
            actionPayload: { targetFolderId: destFolderId },
            eventFacts: { classification: 'confidential' },
          }),
        })
      );
      expect(trigSameFolderMove.status).toBe(201);
      const sameMoveBundle = (await trigSameFolderMove.json()) as {
        approval: { id: string; targetVersion: string };
      };
      const approveSameMove = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${sameMoveBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenantA, secAdminA),
            body: JSON.stringify({
              decision: 'approved',
              expectedTargetVersion: sameMoveBundle.approval.targetVersion,
            }),
          }
        )
      );
      expect(approveSameMove.status).toBe(200);
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const syncRows = await tx
          .selectFrom('sync_changes')
          .select(['action', 'payload_json'])
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', fileMoveId)
          .where('action', '=', 'file.updated')
          .orderBy('seq', 'asc')
          .execute();
        expect(syncRows.length).toBeGreaterThanOrEqual(2);
        const latestPayload = syncRows[syncRows.length - 1]?.payload_json as
          | { version?: string; reason?: string }
          | undefined;
        expect(latestPayload?.version).toBe('3');
        expect(latestPayload?.reason).toBe('move');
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
            eventFacts: { classification: 'internal' },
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
        const carriedTagObj = await tx
          .selectFrom('file_objects')
          .select(['object_key', 'content_sha256', 'size_bytes'])
          .where('tenant_id', '=', tenantA)
          .where('file_id', '=', fileTagId)
          .where('file_version', '=', '2')
          .executeTakeFirstOrThrow();
        expect(carriedTagObj.object_key).toBe(`${tenantA}/tagged.xlsx`);
        expect(carriedTagObj.content_sha256).toBe(tagSha);
        expect(String(carriedTagObj.size_bytes)).toBe('5678');

        const tagSyncEv = await tx
          .selectFrom('sync_changes')
          .select(['action', 'entity_id'])
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', fileTagId)
          .where('action', '=', 'file.updated')
          .executeTakeFirst();
        expect(tagSyncEv).toEqual({ action: 'file.updated', entity_id: fileTagId });

        // 4985166087: Auto-commit must also project operation result into file timeline
        const tlRows = await tx
          .selectFrom('timeline_entries')
          .select(['event_type', 'source_name'])
          .where('tenant_id', '=', tenantA)
          .where('item_id', '=', fileTagId)
          .execute();
        expect(tlRows).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              event_type: 'governance.operation_committed',
              source_name: 'draflow',
            }),
          ])
        );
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
        const syncEv = await tx
          .selectFrom('sync_changes')
          .select(['action', 'entity_id'])
          .where('tenant_id', '=', tenantA)
          .where('entity_id', '=', fileQuarantineId)
          .where('action', '=', 'file.quarantined')
          .executeTakeFirst();
        expect(syncEv).toEqual({ action: 'file.quarantined', entity_id: fileQuarantineId });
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
            eventFacts: { classification: 'confidential' },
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
            eventFacts: { classification: 'confidential' },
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
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
            eventFacts: { classification: 'confidential' },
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
          body: JSON.stringify({ decision: 'rejected', reason: 'returned', expectedTargetVersion: '1' }),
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
            eventFacts: { classification: 'confidential' },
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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
            eventFacts: { classification: 'confidential' },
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
          body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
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

      // Issue #51 / C-12d: assert all Draflow audit_logs paths in Test 1
      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        const dfAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenantA)
          .where('action', 'like', 'governance.%')
          .execute();
        const actions = new Set(dfAudits.map((r) => r.action));
        expect(actions.has('governance.approval.expired')).toBe(true);
        expect(actions.has('governance.approval.decided')).toBe(true);
        expect(
          dfAudits.some(
            (r) =>
              r.action === 'governance.operation.committed' &&
              (r.metadata_json as { autoCommitted?: boolean } | null)?.autoCommitted === true
          ),
          'expected auto-committed governance.operation.committed audit_logs row'
        ).toBe(true);
        expect(
          dfAudits.some(
            (r) =>
              (r.action === 'governance.operation.committed' ||
                r.action === 'governance.operation.refused') &&
              Boolean((r.metadata_json as { approvalId?: string } | null)?.approvalId)
          ),
          'expected post-approval governance.operation.committed|refused audit_logs row'
        ).toBe(true);
      });
    });

    it('enforces move authz_epoch bump & classification floor, rejects unsupported custom topologies, validates Retraced outbox events, and avoids trigger/approve deadlocks', async () => {
      const tenant = `tenant-df-r1-${crypto.randomUUID().slice(0, 8)}`;
      const secAdmin = 'u-dfr1-secadmin';
      const editor = 'u-dfr1-editor';

      let srcFolderId = '';
      let confParentId = '';
      let destChildId = '';
      let quarantineFolderId = '';
      const internalFileId = crypto.randomUUID();
      const extraFileId = crypto.randomUUID();
      const quarantineFileId = crypto.randomUUID();
      const deadlockFileId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenant, name: 'Draflow R1 Org', slug: tenant })
          .execute();
        await tx
          .insertInto('tenant_policies')
          .values({ tenant_id: tenant })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: secAdmin,
              tenant_id: tenant,
              email: 'secadmin@dfr1.test',
              display_name: 'Sec Admin',
              role: 'sec_admin',
              user_type: 'member',
            },
            {
              id: editor,
              tenant_id: tenant,
              email: 'editor@dfr1.test',
              display_name: 'Editor',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const src = await createFolder(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          parentId: null,
          name: 'SrcInternal',
          classification: 'internal',
        });
        srcFolderId = src.folderId;

        const confParent = await createFolder(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          parentId: null,
          name: 'ConfParent',
          classification: 'confidential',
        });
        confParentId = confParent.folderId;

        const child = await createFolder(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          parentId: confParentId,
          name: 'DestChild',
          classification: 'internal',
        });
        destChildId = child.folderId;

        // Force child folder row to 'internal' so the test proves ancestor floor inheritance via folder_closures
        await tx
          .updateTable('folders')
          .set({ classification: 'internal' })
          .where('tenant_id', '=', tenant)
          .where('id', '=', destChildId)
          .execute();

        const quar = await createFolder(tx, {
          tenantId: tenant,
          actorId: secAdmin,
          actorEmail: 'secadmin@dfr1.test',
          parentId: null,
          name: 'QuarantineR1',
          classification: 'confidential',
        });
        quarantineFolderId = quar.folderId;

        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenant,
            target_type: 'folder',
            target_id: srcFolderId,
            grantee_type: 'user',
            grantee_id: secAdmin,
            role: 'co_owner',
            granted_by: editor,
          })
          .execute();

        await tx
          .insertInto('files')
          .values([
            {
              id: internalFileId,
              tenant_id: tenant,
              folder_id: srcFolderId,
              name: 'move-me.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '512',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: editor,
              updated_by: editor,
              deleted_at: null,
            },
            {
              id: extraFileId,
              tenant_id: tenant,
              folder_id: srcFolderId,
              name: 'extra.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '512',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: editor,
              updated_by: editor,
              deleted_at: null,
            },
            {
              id: quarantineFileId,
              tenant_id: tenant,
              folder_id: srcFolderId,
              name: 'quar-me.csv',
              extension: 'csv',
              mime_type: 'text/csv',
              size_bytes: '256',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: editor,
              updated_by: editor,
              deleted_at: null,
            },
            {
              id: deadlockFileId,
              tenant_id: tenant,
              folder_id: srcFolderId,
              name: 'lock-order.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '128',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: editor,
              updated_by: editor,
              deleted_at: null,
            },
          ])
          .execute();
      });

      const app = createOltpApp({ db: appDbHandle.db, allowTestHeaderAuth: true });

      const ruleRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            rule: buildRule({ id: 'r1-rule', revision: 1, classificationEq: 'internal' }),
          }),
        })
      );
      expect(ruleRes.status).toBe(201);
      const ruleBody = (await ruleRes.json()) as { contentDigest: string };

      // 4984974057: Reject custom workflow with sequential approvals on publish (422)
      const { workflow: baseWf } = buildGovernanceWorkflowDefinition({
        definitionId: 'wf-seq-bad',
        revision: 1,
        name: 'Bad Sequential Approvals',
        pinnedRuleId: 'r1-rule',
        pinnedRuleRevision: 1,
        pinnedRuleContentDigest: ruleBody.contentDigest,
        approvalPolicyId: 'pol-r1',
        approvalPolicyRevision: 1,
        autoCommitWhenUnmatched: false,
      });
      const badCustomWf = {
        ...baseWf,
        nodes: [
          ...baseWf.nodes,
          {
            id: 'approval_2',
            type: APPROVAL_NODE_TYPE,
            typeVersion: 1,
            name: 'Second Approval',
            position: { x: 620, y: -80 },
            parameters: {
              operationId: '={{ $json.operationId }}',
              approvalStepId: 'second_step',
              policyId: 'pol-r1',
              policyRevision: 1,
              occurrence: 1,
            },
          },
        ],
        connections: [
          ...baseWf.connections.filter((c) => c.id !== 'c_approval_approved_commit'),
          {
            id: 'c_a1_a2',
            from: { node: 'approval', port: 'main', index: 0 },
            to: { node: 'approval_2', port: 'main', index: 0 },
          },
          {
            id: 'c_a2_cmd',
            from: { node: 'approval_2', port: 'main', index: 0 },
            to: { node: 'commit_cmd', port: 'main', index: 0 },
          },
        ],
      };
      const badWfRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            definitionId: 'wf-seq-bad',
            revision: 1,
            name: 'Bad Sequential Approvals',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'r1-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-r1',
            approvalPolicyRevision: 1,
            workflow: badCustomWf,
          }),
        })
      );
      expect(badWfRes.status).toBe(422);
      expect(((await badWfRes.json()) as { code?: string }).code).toBe(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY'
      );

      // 4985166079: Reject custom workflow with hardcoded literal operationId on approval node (422)
      const badLiteralOpWf = {
        ...baseWf,
        nodes: baseWf.nodes.map((n) =>
          n.type === APPROVAL_NODE_TYPE
            ? { ...n, parameters: { ...n.parameters, operationId: 'hardcoded-op' } }
            : n
        ),
      };
      const badLiteralOpRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            definitionId: 'wf-literal-op-bad',
            revision: 1,
            name: 'Bad Literal OperationId',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'r1-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-r1',
            approvalPolicyRevision: 1,
            workflow: badLiteralOpWf,
          }),
        })
      );
      expect(badLiteralOpRes.status).toBe(422);
      expect(((await badLiteralOpRes.json()) as { code?: string }).code).toBe(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY'
      );

      // Publish valid workflow for file.uploaded & dlp.scan_completed
      expect(
        (
          await app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
              method: 'POST',
              headers: headersFor(tenant, secAdmin),
              body: JSON.stringify({
                definitionId: 'wf-r1-move',
                revision: 1,
                name: 'Move Workflow R1',
                triggerEvent: 'file.uploaded',
                pinnedRuleId: 'r1-rule',
                pinnedRuleRevision: 1,
                approvalPolicyId: 'pol-r1',
                approvalPolicyRevision: 1,
              }),
            })
          )
        ).status
      ).toBe(201);
      expect(
        (
          await app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
              method: 'POST',
              headers: headersFor(tenant, secAdmin),
              body: JSON.stringify({
                definitionId: 'wf-r1-quar',
                revision: 1,
                name: 'Quarantine Workflow R1',
                triggerEvent: 'dlp.scan_completed',
                pinnedRuleId: 'r1-rule',
                pinnedRuleRevision: 1,
                approvalPolicyId: 'pol-r1',
                approvalPolicyRevision: 1,
              }),
            })
          )
        ).status
      ).toBe(201);

      // Grab authz_epoch and a pagination cursor BEFORE moving the file
      const epochBeforeMove = await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const t = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', tenant)
          .executeTakeFirstOrThrow();
        return BigInt(t.authz_epoch);
      });
      const searchBefore = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/files/search?limit=1', {
          headers: headersFor(tenant, editor),
        })
      );
      expect(searchBefore.status).toBe(200);
      const { nextCursor } = (await searchBefore.json()) as { nextCursor: string | null };
      expect(nextCursor).toBeTruthy();

      // 4984974047 & 4984974051: Move internal file into child under confidential parent
      const trigMove = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'r1-move-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: internalFileId,
            purpose: 'move',
            actionPayload: { targetFolderId: destChildId },
            eventFacts: { classification: 'internal' },
          }),
        })
      );
      expect(trigMove.status).toBe(201);
      const moveBundle = (await trigMove.json()) as { approval: { id: string } };
      const approveMove = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${moveBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, secAdmin),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(approveMove.status).toBe(200);

      // Verify authz_epoch incremented AND file classification escalated to confidential
      const epochAfterMove = await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const t = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', tenant)
          .executeTakeFirstOrThrow();
        const f = await tx
          .selectFrom('files')
          .select(['folder_id', 'classification'])
          .where('tenant_id', '=', tenant)
          .where('id', '=', internalFileId)
          .executeTakeFirstOrThrow();
        expect(f.folder_id).toBe(destChildId);
        expect(f.classification).toBe('confidential');
        return BigInt(t.authz_epoch);
      });
      expect(epochAfterMove).toBe(epochBeforeMove + 1n);

      // Cursor obtained before the move must now be rejected as stale
      const staleSearch = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/files/search?limit=1&cursor=${encodeURIComponent(nextCursor!)}`,
          { headers: headersFor(tenant, editor) }
        )
      );
      expect(staleSearch.status).toBe(409);

      // Also verify quarantine with targetFolderId advances authz_epoch
      const trigQuar = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin, { 'Idempotency-Key': 'r1-quar-1' }),
          body: JSON.stringify({
            triggerEvent: 'dlp.scan_completed',
            targetFileId: quarantineFileId,
            purpose: 'quarantine',
            actionPayload: { targetFolderId: quarantineFolderId, reasonCode: 'DLP_MATCH' },
            eventFacts: { classification: 'internal', dlpMatchCount: 2 },
          }),
        })
      );
      expect(trigQuar.status).toBe(201);
      const quarBundle = (await trigQuar.json()) as { approval: { id: string } };
      // Add another sec_admin or use a different approver? Use editor with no self-approval?
      // Create a second sec_admin user to avoid self-approval check
      const secAdmin2 = 'u-dfr1-secadmin-2';
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: secAdmin2,
            tenant_id: tenant,
            email: 'secadmin2@dfr1.test',
            display_name: 'Sec Admin 2',
            role: 'sec_admin',
            user_type: 'member',
          })
          .execute();
      });
      const approveQuar = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${quarBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, secAdmin2),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(approveQuar.status).toBe(200);
      const epochAfterQuar = await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const t = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', tenant)
          .executeTakeFirstOrThrow();
        return BigInt(t.authz_epoch);
      });
      expect(epochAfterQuar).toBe(epochAfterMove + 1n);

      // 4984974063: Concurrent trigger + approve on the same file across iterations -> zero 40P01 deadlocks
      for (let i = 0; i < 5; i++) {
        const seedRes = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/governance/events', {
            method: 'POST',
            headers: headersFor(tenant, editor, { 'Idempotency-Key': `dl-seed-${i}` }),
            body: JSON.stringify({
              triggerEvent: 'file.uploaded',
              targetFileId: deadlockFileId,
              purpose: 'tag',
              actionPayload: { tags: [`seed-${i}`] },
              eventFacts: { classification: 'internal' },
            }),
          })
        );
        expect(seedRes.status).toBe(201);
        const seedBundle = (await seedRes.json()) as {
          approval: { id: string; targetVersion: string };
        };

        const [approveRes, concurrentTrigRes] = await Promise.all([
          app.fetch(
            new Request(
              `http://127.0.0.1/v1/oltp/governance/approvals/${seedBundle.approval.id}/decide`,
              {
                method: 'POST',
                headers: headersFor(tenant, secAdmin),
                body: JSON.stringify({
                  decision: 'approved',
                  expectedTargetVersion: seedBundle.approval.targetVersion,
                }),
              }
            )
          ),
          app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/events', {
              method: 'POST',
              headers: headersFor(tenant, editor, { 'Idempotency-Key': `dl-conc-${i}` }),
              body: JSON.stringify({
                triggerEvent: 'file.uploaded',
                targetFileId: deadlockFileId,
                purpose: 'tag',
                actionPayload: { tags: [`conc-${i}`] },
                eventFacts: { classification: 'internal' },
              }),
            })
          ),
        ]);
        expect(approveRes.status).toBe(200);
        expect(concurrentTrigRes.status).toBe(201);
      }

      // 4985075097: Concurrent governance file move approval vs moveFolderSubtree moving dest under a confidential parent
      for (let i = 0; i < 3; i++) {
        let movingDestId = '';
        let confRootId = '';
        const raceMoveFileId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
          const movingDest = await createFolder(tx, {
            tenantId: tenant,
            actorId: editor,
            actorEmail: 'editor@dfr1.test',
            parentId: null,
            name: `MovingDest-${i}`,
            classification: 'internal',
          });
          movingDestId = movingDest.folderId;

          const confRoot = await createFolder(tx, {
            tenantId: tenant,
            actorId: editor,
            actorEmail: 'editor@dfr1.test',
            parentId: null,
            name: `ConfRoot-${i}`,
            classification: 'confidential',
          });
          confRootId = confRoot.folderId;

          await tx
            .insertInto('files')
            .values({
              id: raceMoveFileId,
              tenant_id: tenant,
              folder_id: srcFolderId,
              name: `race-move-${i}.pdf`,
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: '256',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: editor,
              updated_by: editor,
              deleted_at: null,
            })
            .execute();
        });

        const trigRaceMove = await app.fetch(
          new Request('http://127.0.0.1/v1/oltp/governance/events', {
            method: 'POST',
            headers: headersFor(tenant, editor, { 'Idempotency-Key': `r2-move-race-${i}` }),
            body: JSON.stringify({
              triggerEvent: 'file.uploaded',
              targetFileId: raceMoveFileId,
              purpose: 'move',
              actionPayload: { targetFolderId: movingDestId },
              eventFacts: { classification: 'internal' },
            }),
          })
        );
        expect(trigRaceMove.status).toBe(201);
        const raceMoveBundle = (await trigRaceMove.json()) as { approval: { id: string } };

        const [govMoveApproveRes] = await Promise.all([
          app.fetch(
            new Request(
              `http://127.0.0.1/v1/oltp/governance/approvals/${raceMoveBundle.approval.id}/decide`,
              {
                method: 'POST',
                headers: headersFor(tenant, secAdmin),
                body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
              }
            )
          ),
          withTenantTransaction(appDbHandle.db, tenant, (tx) =>
            moveFolderSubtree(tx, {
              tenantId: tenant,
              actorId: editor,
              actorEmail: 'editor@dfr1.test',
              folderId: movingDestId,
              targetParentId: confRootId,
            })
          ),
        ]);
        expect(govMoveApproveRes.status).toBe(200);

        await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
          const f = await tx
            .selectFrom('files')
            .select(['folder_id', 'classification'])
            .where('tenant_id', '=', tenant)
            .where('id', '=', raceMoveFileId)
            .executeTakeFirstOrThrow();
          expect(f.folder_id).toBe(movingDestId);
          expect(f.classification).toBe('confidential');
        });
      }

      // 4985166093: Moving a file's containing subtree under a confidential parent must increment
      // files.version and invalidate any pending governance approval (TARGET_VERSION_MISMATCH).
      let escSubId = '';
      let escRootId = '';
      const escFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const sub = await createFolder(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          parentId: null,
          name: 'EscSub',
          classification: 'internal',
        });
        escSubId = sub.folderId;

        const root = await createFolder(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          parentId: null,
          name: 'EscConfidentialRoot',
          classification: 'confidential',
        });
        escRootId = root.folderId;

        await tx
          .insertInto('files')
          .values({
            id: escFileId,
            tenant_id: tenant,
            folder_id: escSubId,
            name: 'esc-share.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'internal',
            current_version_id: null,
            version: '1',
            created_by: editor,
            updated_by: editor,
            deleted_at: null,
          })
          .execute();
      });

      expect(
        (
          await app.fetch(
            new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
              method: 'POST',
              headers: headersFor(tenant, secAdmin),
              body: JSON.stringify({
                definitionId: 'wf-r3-share',
                revision: 1,
                name: 'Share Workflow R3',
                triggerEvent: 'file.share_requested',
                pinnedRuleId: 'r1-rule',
                pinnedRuleRevision: 1,
                approvalPolicyId: 'pol-r3',
                approvalPolicyRevision: 1,
              }),
            })
          )
        ).status
      ).toBe(201);

      const trigEsc = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'r3-esc-share-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: escFileId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner' },
            eventFacts: { classification: 'internal' },
          }),
        })
      );
      expect(trigEsc.status).toBe(201);
      const escBundle = (await trigEsc.json()) as {
        operation: { id: string; targetVersion: string };
        approval: { id: string };
      };
      expect(escBundle.operation.targetVersion).toBe('1');

      await withTenantTransaction(appDbHandle.db, tenant, (tx) =>
        moveFolderSubtree(tx, {
          tenantId: tenant,
          actorId: editor,
          actorEmail: 'editor@dfr1.test',
          folderId: escSubId,
          targetParentId: escRootId,
        })
      );

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const f = await tx
          .selectFrom('files')
          .select(['classification', 'version'])
          .where('tenant_id', '=', tenant)
          .where('id', '=', escFileId)
          .executeTakeFirstOrThrow();
        expect(f.classification).toBe('confidential');
        expect(String(f.version)).toBe('2');
      });

      const escApproveRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${escBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, secAdmin),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(escApproveRes.status).toBe(200);
      const escApproveBody = (await escApproveRes.json()) as {
        operation: { status: string; failureCode: string };
      };
      expect(escApproveBody.operation.status).toBe('refused');
      expect(escApproveBody.operation.failureCode).toBe('TARGET_VERSION_MISMATCH');

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const grants = await tx
          .selectFrom('file_share_grants')
          .select('id')
          .where('tenant_id', '=', tenant)
          .where('file_id', '=', escFileId)
          .execute();
        expect(grants).toHaveLength(0);
      });

      // Cancel one pending operation as editor so governance.operation.canceled attribution is verified too
      const trigCancel = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'r2-cancel-actor-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: deadlockFileId,
            purpose: 'tag',
            actionPayload: { tags: ['cancel-me'] },
            eventFacts: { classification: 'internal' },
          }),
        })
      );
      expect(trigCancel.status).toBe(201);
      const cancelBundle = (await trigCancel.json()) as { operation: { id: string } };
      const cancelRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/operations/${cancelBundle.operation.id}/cancel`,
          {
            method: 'POST',
            headers: headersFor(tenant, editor),
          }
        )
      );
      expect(cancelRes.status).toBe(200);

      // 4984974060 & 4985075104: Every governance.* Retraced outbox event written to PostgreSQL must build cleanly and preserve actorId
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const rows = await tx
          .selectFrom('outbox_events')
          .selectAll()
          .where('tenant_id', '=', tenant)
          .where('sink', '=', 'retraced')
          .where('event_type', 'like', 'governance.%')
          .execute();
        expect(rows.length).toBeGreaterThanOrEqual(5);
        const expectedActors = new Set([secAdmin, secAdmin2, editor]);
        let sawCanceled = false;
        let sawRulePublished = false;
        let sawWorkflowPublished = false;
        for (const row of rows) {
          const built = buildRetracedEventPayload(row);
          expect(built.ok, `failed for ${row.event_type}`).toBe(true);
          if (built.ok) {
            expect(built.payload.actor.id, row.event_type).not.toBe('system');
            expect(expectedActors.has(built.payload.actor.id), row.event_type).toBe(true);
            if (row.event_type === 'governance.rule.published') {
              expect(built.payload.actor.id).toBe(secAdmin);
              sawRulePublished = true;
            }
            if (row.event_type === 'governance.workflow.published') {
              expect(built.payload.actor.id).toBe(secAdmin);
              sawWorkflowPublished = true;
            }
            if (row.event_type === 'governance.operation.canceled') {
              expect(built.payload.actor.id).toBe(editor);
              sawCanceled = true;
            }
          }
        }
        expect(sawRulePublished).toBe(true);
        expect(sawWorkflowPublished).toBe(true);
        expect(sawCanceled).toBe(true);

        const govAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenant)
          .where('action', 'like', 'governance.%')
          .execute();
        const govActions = new Set(govAudits.map((r) => r.action));
        for (const expectedAction of [
          'governance.rule.published',
          'governance.workflow.published',
          'governance.operation.triggered',
          'governance.operation.canceled',
        ]) {
          expect(govActions.has(expectedAction), `missing audit_logs action ${expectedAction}`).toBe(true);
        }
      });

      // Phase 3 hardening H-3: non-admin cannot trigger dlp.scan_completed or supply dlpMatchCount facts
      const privTriggerRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'h3-priv-trig-1' }),
          body: JSON.stringify({
            triggerEvent: 'dlp.scan_completed',
            targetFileId: deadlockFileId,
            purpose: 'tag',
            actionPayload: { tags: ['nope'] },
            eventFacts: { classification: 'internal' },
          }),
        })
      );
      expect(privTriggerRes.status).toBe(403);
      expect(((await privTriggerRes.json()) as { code?: string }).code).toBe(
        'PRIVILEGED_TRIGGER_EVENT'
      );

      const spoofDlpFactRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'h3-spoof-dlp-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: deadlockFileId,
            purpose: 'tag',
            actionPayload: { tags: ['bypass'] },
            eventFacts: { dlpMatchCount: 0 },
          }),
        })
      );
      expect(spoofDlpFactRes.status).toBe(403);
      expect(((await spoofDlpFactRes.json()) as { code?: string }).code).toBe(
        'UNTRUSTED_EVENT_FACTS'
      );

      // Phase 3 hardening H-3: quarantine revokes existing active file_share_grants and blocks share_allow
      const quarShareFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: quarShareFileId,
            tenant_id: tenant,
            folder_id: srcFolderId,
            name: 'shared-then-quar.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'internal',
            current_version_id: null,
            version: '1',
            created_by: editor,
            updated_by: editor,
            deleted_at: null,
          })
          .execute();
      });

      // Grant share_allow first
      const initShareTrig = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'h3-share-init-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: quarShareFileId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner', expiresInHours: 24 },
          }),
        })
      );
      expect(initShareTrig.status).toBe(201);
      const initShareBundle = (await initShareTrig.json()) as { approval: { id: string } };
      expect(
        (
          await app.fetch(
            new Request(
              `http://127.0.0.1/v1/oltp/governance/approvals/${initShareBundle.approval.id}/decide`,
              {
                method: 'POST',
                headers: headersFor(tenant, secAdmin),
                body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
              }
            )
          )
        ).status
      ).toBe(200);

      // Quarantine the file as secAdmin -> must atomically revoke active share grant
      const trigQuarShared = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin, { 'Idempotency-Key': 'h3-quar-revoke-1' }),
          body: JSON.stringify({
            triggerEvent: 'dlp.scan_completed',
            targetFileId: quarShareFileId,
            purpose: 'quarantine',
            actionPayload: { targetFolderId: quarantineFolderId, reasonCode: 'DLP_PII' },
            eventFacts: { dlpMatchCount: 2 },
          }),
        })
      );
      expect(trigQuarShared.status).toBe(201);
      const quarSharedBundle = (await trigQuarShared.json()) as { approval: { id: string } };
      const approveQuarShared = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${quarSharedBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, secAdmin2),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(approveQuarShared.status).toBe(200);
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const grants = await tx
          .selectFrom('file_share_grants')
          .select('revoked_at')
          .where('tenant_id', '=', tenant)
          .where('file_id', '=', quarShareFileId)
          .execute();
        expect(grants).toHaveLength(1);
        expect(grants[0]?.revoked_at).not.toBeNull();
      });

      // Subsequent share_allow trigger on quarantined file must be rejected with 403 FILE_QUARANTINED
      const shareAfterQuar = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin, { 'Idempotency-Key': 'h3-share-after-quar' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: quarShareFileId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner' },
          }),
        })
      );
      expect(shareAfterQuar.status).toBe(403);
      expect(((await shareAfterQuar.json()) as { code?: string }).code).toBe('FILE_QUARANTINED');

      // Pending share_allow approved after file gets quarantined tag must be refused with FILE_QUARANTINED
      const pendingShareFileId = crypto.randomUUID();
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: pendingShareFileId,
            tenant_id: tenant,
            folder_id: srcFolderId,
            name: 'pending-then-quar.pdf',
            extension: 'pdf',
            mime_type: 'application/pdf',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'internal',
            current_version_id: null,
            version: '1',
            created_by: editor,
            updated_by: editor,
            deleted_at: null,
          })
          .execute();
      });
      const pendingShareRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'h3-pending-quar-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.share_requested',
            targetFileId: pendingShareFileId,
            purpose: 'share_allow',
            actionPayload: { scope: 'external_partner' },
          }),
        })
      );
      expect(pendingShareRes.status).toBe(201);
      const pendingShareBundle = (await pendingShareRes.json()) as { approval: { id: string } };
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('file_tags')
          .values({
            tenant_id: tenant,
            file_id: pendingShareFileId,
            tag: 'quarantined',
            applied_by: secAdmin,
            operation_id: null,
            created_at: new Date(),
          })
          .execute();
      });
      const approvePendingQuar = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${pendingShareBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, secAdmin),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(approvePendingQuar.status).toBe(200);
      const pendingQuarBody = (await approvePendingQuar.json()) as {
        operation: { status: string; failureCode: string };
      };
      expect(pendingQuarBody.operation.status).toBe('refused');
      expect(pendingQuarBody.operation.failureCode).toBe('FILE_QUARANTINED');

      // Phase 3 hardening L-2: oversized rule body returns 413 PAYLOAD_TOO_LARGE
      const hugeRuleRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            rule: {
              ...buildRule({ id: 'huge-rule', revision: 1 }),
              title: 'a'.repeat(70_000),
            },
          }),
        })
      );
      expect(hugeRuleRes.status).toBe(413);
      expect(((await hugeRuleRes.json()) as { code?: string }).code).toBe('PAYLOAD_TOO_LARGE');

      // Issue #51 / C-12d: cover & assert remaining Draflow denial, noop, and workflow-error audits
      const ruleDenyRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenant, editor),
          body: JSON.stringify({ rule: buildRule({ id: 'deny-rule', revision: 1 }) }),
        })
      );
      expect(ruleDenyRes.status).toBe(403);

      const wfDenyRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenant, editor),
          body: JSON.stringify({
            definitionId: 'wf-deny',
            revision: 1,
            name: 'Deny Workflow',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'r1-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-r1',
            approvalPolicyRevision: 1,
          }),
        })
      );
      expect(wfDenyRes.status).toBe(403);

      // Non-admin approval decision denial (requires_governance_admin)
      const approveDenyRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/approvals/${pendingShareBundle.approval.id}/decide`,
          {
            method: 'POST',
            headers: headersFor(tenant, editor),
            body: JSON.stringify({ decision: 'approved', expectedTargetVersion: '1' }),
          }
        )
      );
      expect(approveDenyRes.status).toBe(403);

      // Non-requester non-admin cancel denial (not_requester_or_admin)
      const outsiderCancelId = `u-out-${crypto.randomUUID().slice(0, 8)}`;
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('users')
          .values({
            id: outsiderCancelId,
            tenant_id: tenant,
            email: 'outsider@df.test',
            display_name: 'Outsider',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });
      const cancelDenyRes = await app.fetch(
        new Request(
          `http://127.0.0.1/v1/oltp/governance/operations/${cancelBundle.operation.id}/cancel`,
          {
            method: 'POST',
            headers: headersFor(tenant, outsiderCancelId),
          }
        )
      );
      expect(cancelDenyRes.status).toBe(403);

      // Unauthorized trigger access check denial (L1785)
      const unauthTriggerRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, outsiderCancelId, { 'Idempotency-Key': 'df-unauth-trig-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: pendingShareFileId,
            purpose: 'tag',
            actionPayload: { tags: ['nope'] },
          }),
        })
      );
      expect(unauthTriggerRes.status).toBe(403);

      // Unmatched rule with autoCommitWhenUnmatched: false -> governance.operation.noop (L2330)
      const noopRuleRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/rules', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            rule: buildRule({ id: 'noop-never-match', revision: 1, classificationEq: 'public' }),
          }),
        })
      );
      expect([200, 201]).toContain(noopRuleRes.status);
      const noopRuleBody = (await noopRuleRes.json()) as { contentDigest: string };
      const noopWfRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/workflows', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin),
          body: JSON.stringify({
            definitionId: 'wf-noop-audit',
            revision: 1,
            name: 'Noop Audit Workflow',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'noop-never-match',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'pol-noop',
            approvalPolicyRevision: 1,
            autoCommitWhenUnmatched: false,
            workflow: buildGovernanceWorkflowDefinition({
              definitionId: 'wf-noop-audit',
              revision: 1,
              name: 'Noop Audit Workflow',
              pinnedRuleId: 'noop-never-match',
              pinnedRuleRevision: 1,
              pinnedRuleContentDigest: noopRuleBody.contentDigest,
              approvalPolicyId: 'pol-noop',
              approvalPolicyRevision: 1,
              autoCommitWhenUnmatched: false,
            }).workflow,
          }),
        })
      );
      expect([200, 201]).toContain(noopWfRes.status);
      const noopTrigRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, secAdmin, { 'Idempotency-Key': 'df-noop-trig-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: pendingShareFileId,
            purpose: 'tag',
            definitionId: 'wf-noop-audit',
            definitionRevision: 1,
            eventFacts: { dlpMatchCount: 0 },
            actionPayload: { tags: ['never-applied'] },
          }),
        })
      );
      expect([200, 201]).toContain(noopTrigRes.status);

      // Broken workflow node (unresolved rule reference) -> governance.operation.failed (L1992)
      const brokenWfId = 'wf-broken-audit';
      const { workflow: brokenWf, contentDigest: brokenDigest } = buildGovernanceWorkflowDefinition({
        definitionId: brokenWfId,
        revision: 1,
        name: 'Broken Audit Workflow',
        pinnedRuleId: 'does-not-exist-rule',
        pinnedRuleRevision: 99,
        pinnedRuleContentDigest: '0'.repeat(64),
        approvalPolicyId: 'pol-broken',
        approvalPolicyRevision: 1,
        autoCommitWhenUnmatched: false,
      });
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx
          .insertInto('governance_workflow_definitions')
          .values({
            tenant_id: tenant,
            definition_id: brokenWfId,
            revision: 1,
            name: 'Broken Audit Workflow',
            trigger_event: 'file.uploaded',
            pinned_rule_id: 'r1-rule',
            pinned_rule_revision: 1,
            approval_policy_id: 'pol-broken',
            approval_policy_revision: 1,
            auto_commit_when_unmatched: false,
            workflow_json: brokenWf as unknown as Record<string, unknown>,
            content_digest: brokenDigest,
            active: true,
            created_by: secAdmin,
          })
          .execute();
      });
      const failTrigRes = await app.fetch(
        new Request('http://127.0.0.1/v1/oltp/governance/events', {
          method: 'POST',
          headers: headersFor(tenant, editor, { 'Idempotency-Key': 'df-fail-trig-1' }),
          body: JSON.stringify({
            triggerEvent: 'file.uploaded',
            targetFileId: pendingShareFileId,
            purpose: 'tag',
            definitionId: brokenWfId,
            definitionRevision: 1,
            actionPayload: { tags: ['will-fail'] },
          }),
        })
      );
      expect(failTrigRes.status).toBe(201);
      const failTrigBody = (await failTrigRes.json()) as {
        operation: { id: string; status: string; failureCode: string | null };
      };
      expect(failTrigBody.operation.status).toBe('failed');
      expect(failTrigBody.operation.failureCode).toBe('WORKFLOW_ERROR');

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const dfAudits = await tx
          .selectFrom('audit_logs')
          .select(['action', 'operation_id', 'status', 'metadata_json'])
          .where('tenant_id', '=', tenant)
          .where('action', 'like', 'governance.%')
          .execute();
        const actions = new Set(dfAudits.map((r) => r.action));
        for (const a of [
          'governance.rule.publish_denied',
          'governance.workflow.publish_denied',
          'governance.operation.denied',
          'governance.operation.failed',
          'governance.operation.noop',
          'governance.approval.denied',
          'governance.operation.cancel_denied',
        ]) {
          expect(actions.has(a), `missing ${a}`).toBe(true);
        }
        const failedAudit = dfAudits.filter(
          (r) =>
            r.action === 'governance.operation.failed' &&
            r.operation_id === failTrigBody.operation.id
        );
        expect(failedAudit).toHaveLength(1);
        expect(failedAudit[0]?.status).toBe('failed');
        const deniedReasons = new Set(
          dfAudits
            .filter((r) => r.action === 'governance.operation.denied')
            .map((r) => (r.metadata_json as { reason?: string } | null)?.reason)
        );
        expect(deniedReasons.has('privileged_trigger_event')).toBe(true);
        expect(deniedReasons.has('untrusted_dlp_event_facts')).toBe(true);
        expect(deniedReasons.has('file_quarantined')).toBe(true);
        expect(
          [...deniedReasons].some(
            (r) =>
              r &&
              !['privileged_trigger_event', 'untrusted_dlp_event_facts', 'file_quarantined'].includes(r)
          ),
          'expected accessCheck governance.operation.denied reason'
        ).toBe(true);
        expect(
          dfAudits.some(
            (r) =>
              r.action === 'governance.approval.denied' &&
              (r.metadata_json as { reason?: string } | null)?.reason === 'requires_governance_admin'
          )
        ).toBe(true);
        expect(
          dfAudits.some(
            (r) =>
              r.action === 'governance.operation.cancel_denied' &&
              (r.metadata_json as { reason?: string } | null)?.reason === 'not_requester_or_admin'
          )
        ).toBe(true);
      });
    });

    it('Issue #51 Batch B-2: covers draflow-governance-repository authz, replay, destination, approval commit, and state guards', async () => {
      const tenant = `t-df-b2-${crypto.randomUUID().slice(0, 8)}`;
      const secAdminId = `u-sec-${crypto.randomUUID().slice(0, 6)}`;
      const editorId = `u-ed-${crypto.randomUUID().slice(0, 6)}`;
      const viewerId = `u-vw-${crypto.randomUUID().slice(0, 6)}`;
      const uploaderId = `u-up-${crypto.randomUUID().slice(0, 6)}`;
      const guestId = `u-gu-${crypto.randomUUID().slice(0, 6)}`;
      const suspId = `u-su-${crypto.randomUUID().slice(0, 6)}`;
      const otherId = `u-ot-${crypto.randomUUID().slice(0, 6)}`;
      let srcFolderId = '';
      let dstFolderId = '';
      const fileId = crypto.randomUUID();
      let editorPermId = '';
      let dstEditorPermId = '';
      let ruleDigest = '';

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenant, name: 'DF B2', slug: tenant }).execute();
        await tx
          .insertInto('users')
          .values([
            { id: secAdminId, tenant_id: tenant, email: 'sec@dfb2.test', display_name: 'Sec', role: 'sec_admin', user_type: 'member', status: 'active' },
            { id: editorId, tenant_id: tenant, email: 'ed@dfb2.test', display_name: 'Ed', role: 'member', user_type: 'member', status: 'active' },
            { id: viewerId, tenant_id: tenant, email: 'vw@dfb2.test', display_name: 'Vw', role: 'member', user_type: 'member', status: 'active' },
            { id: uploaderId, tenant_id: tenant, email: 'up@dfb2.test', display_name: 'Up', role: 'member', user_type: 'member', status: 'active' },
            { id: guestId, tenant_id: tenant, email: 'gu@dfb2.test', display_name: 'Gu', role: 'member', user_type: 'guest', status: 'active' },
            { id: suspId, tenant_id: tenant, email: 'su@dfb2.test', display_name: 'Su', role: 'member', user_type: 'member', status: 'suspended' },
            { id: otherId, tenant_id: tenant, email: 'ot@dfb2.test', display_name: 'Ot', role: 'member', user_type: 'member', status: 'active' },
          ])
          .execute();
        const src = await createFolder(tx, { tenantId: tenant, actorId: secAdminId, actorEmail: 'sec@dfb2.test', parentId: null, name: 'DFB2Src' });
        const dst = await createFolder(tx, { tenantId: tenant, actorId: secAdminId, actorEmail: 'sec@dfb2.test', parentId: null, name: 'DFB2Dst' });
        srcFolderId = src.folderId;
        dstFolderId = dst.folderId;
        editorPermId = crypto.randomUUID();
        dstEditorPermId = crypto.randomUUID();
        await tx
          .insertInto('permissions')
          .values([
            { id: editorPermId, tenant_id: tenant, target_type: 'folder', target_id: srcFolderId, grantee_type: 'user', grantee_id: editorId, role: 'editor', granted_by: secAdminId },
            { id: dstEditorPermId, tenant_id: tenant, target_type: 'folder', target_id: dstFolderId, grantee_type: 'user', grantee_id: editorId, role: 'editor', granted_by: secAdminId },
            { id: crypto.randomUUID(), tenant_id: tenant, target_type: 'folder', target_id: srcFolderId, grantee_type: 'user', grantee_id: viewerId, role: 'viewer', granted_by: secAdminId },
            { id: crypto.randomUUID(), tenant_id: tenant, target_type: 'folder', target_id: dstFolderId, grantee_type: 'user', grantee_id: viewerId, role: 'viewer', granted_by: secAdminId },
            { id: crypto.randomUUID(), tenant_id: tenant, target_type: 'folder', target_id: srcFolderId, grantee_type: 'user', grantee_id: uploaderId, role: 'uploader', granted_by: secAdminId },
            { id: crypto.randomUUID(), tenant_id: tenant, target_type: 'folder', target_id: srcFolderId, grantee_type: 'user', grantee_id: otherId, role: 'viewer', granted_by: secAdminId },
            { id: crypto.randomUUID(), tenant_id: tenant, target_type: 'folder', target_id: dstFolderId, grantee_type: 'user', grantee_id: otherId, role: 'viewer', granted_by: secAdminId },
          ])
          .execute();
        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenant,
            folder_id: srcFolderId,
            name: 'dfb2.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '12',
            classification: 'confidential',
            upload_state: 'active',
            version: '1',
            created_by: secAdminId,
            updated_by: secAdminId,
          })
          .execute();
        const ruleRes = await publishGovernanceRule(
          tx,
          { id: secAdminId, tenantId: tenant, email: 'sec@dfb2.test' },
          { rule: buildRule({ id: 'b2-rule', revision: 1, classificationEq: 'confidential' }) }
        );
        if ('denied' in ruleRes) throw new Error('rule publish denied');
        ruleDigest = ruleRes.contentDigest;
        const wfRes = await publishGovernanceWorkflow(
          tx,
          { id: secAdminId, tenantId: tenant, email: 'sec@dfb2.test' },
          {
            definitionId: 'b2-wf',
            revision: 1,
            name: 'B2 Approval WF',
            triggerEvent: 'file.uploaded',
            pinnedRuleId: 'b2-rule',
            pinnedRuleRevision: 1,
            approvalPolicyId: 'b2-pol',
            approvalPolicyRevision: 1,
            autoCommitWhenUnmatched: false,
            workflow: buildGovernanceWorkflowDefinition({
              definitionId: 'b2-wf',
              revision: 1,
              name: 'B2 Approval WF',
              pinnedRuleId: 'b2-rule',
              pinnedRuleRevision: 1,
              pinnedRuleContentDigest: ruleDigest,
              approvalPolicyId: 'b2-pol',
              approvalPolicyRevision: 1,
              autoCommitWhenUnmatched: false,
            }).workflow,
          }
        );
        if ('denied' in wfRes) throw new Error('wf publish denied');
      });

      const mkU = (id: string, email: string) => ({ id, tenantId: tenant, email });
      const secU = mkU(secAdminId, 'sec@dfb2.test');
      const edU = mkU(editorId, 'ed@dfb2.test');
      const vwU = mkU(viewerId, 'vw@dfb2.test');
      const upU = mkU(uploaderId, 'up@dfb2.test');
      const guU = mkU(guestId, 'gu@dfb2.test');
      const suU = mkU(suspId, 'su@dfb2.test');
      const otU = mkU(otherId, 'ot@dfb2.test');

      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        // L411 / L1718 / L2951 / L3179 — suspended & guest denied (use .resolves so bypassed throws fail as AssertionError)
        await expect(triggerGovernanceEvent(tx, suU, { idempotencyKey: 'b2-su-1', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['x'] } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(triggerGovernanceEvent(tx, guU, { idempotencyKey: 'b2-gu-1', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['x'] } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(cancelGovernanceOperation(tx, suU, { operationId: crypto.randomUUID() })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(getGovernanceOperation(tx, guU, crypto.randomUUID())).resolves.toMatchObject({ denied: true, status: 403 });

        // L3281 / L3316 — non-admin denied listGovernanceRules / listGovernanceWorkflows
        expect(await listGovernanceRules(tx, edU)).toMatchObject({ denied: true, status: 403 });
        expect(await listGovernanceWorkflows(tx, edU)).toMatchObject({ denied: true, status: 403 });

        // L527 — sec_admin with NO ACL on file gets 403 FORBIDDEN on quarantine
        // (if L527 is bypassed, GOVERNANCE_ADMIN_ROLES passes L539 and creates an operation)
        const noAclSecId = `u-df-noacl-sec-${crypto.randomUUID().slice(0, 6)}`;
        await tx
          .insertInto('users')
          .values({
            id: noAclSecId,
            tenant_id: tenant,
            email: `${noAclSecId}@dfb2.test`,
            display_name: 'NoAcl SecAdmin',
            role: 'sec_admin',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await expect(
          triggerGovernanceEvent(tx, mkU(noAclSecId, `${noAclSecId}@dfb2.test`), {
            idempotencyKey: 'b2-noacl-sec-q',
            triggerEvent: 'file.uploaded',
            targetFileId: fileId,
            purpose: 'quarantine',
            definitionId: 'b2-wf',
            definitionRevision: 1,
            actionPayload: { reasonCode: 'NOACL_TEST' },
          })
        ).resolves.toMatchObject({ denied: true, status: 403, code: 'FORBIDDEN' });

        // L527 / L538 / L553 / L567 / L1782 — checkRequesterPurposeAccess
        await expect(triggerGovernanceEvent(tx, upU, { idempotencyKey: 'b2-up-1', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['x'] } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(triggerGovernanceEvent(tx, vwU, { idempotencyKey: 'b2-vw-q', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'quarantine', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { reasonCode: 'TEST' } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(triggerGovernanceEvent(tx, vwU, { idempotencyKey: 'b2-vw-t', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['x'] } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(triggerGovernanceEvent(tx, vwU, { idempotencyKey: 'b2-vw-m', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'move', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { targetFolderId: dstFolderId } })).resolves.toMatchObject({ denied: true, status: 403 });
        await expect(
          triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-404', triggerEvent: 'file.uploaded', targetFileId: crypto.randomUUID(), purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['x'] } })
        ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

        // L473 / L475 / L1819 / L1829 — destination folder check for move & quarantine-move
        await tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenant).where('id', '=', dstEditorPermId).execute();
        await expect(
          triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-dst-m', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'move', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { targetFolderId: dstFolderId } })
        ).rejects.toMatchObject({ status: 403, code: 'DESTINATION_FORBIDDEN' });
        await expect(
          triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-dst-q', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'quarantine', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { targetFolderId: dstFolderId, reasonCode: 'Q' } })
        ).rejects.toMatchObject({ status: 403, code: 'DESTINATION_FORBIDDEN' });
        await tx.updateTable('permissions').set({ role: 'editor' }).where('tenant_id', '=', tenant).where('id', '=', dstEditorPermId).execute();

        // L473 — sec_admin moves to folder without explicit ACL -> allowed
        const secMove = await triggerGovernanceEvent(tx, secU, { idempotencyKey: 'b2-sec-m', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'move', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { targetFolderId: dstFolderId } });
        expect('operation' in secMove).toBe(true);
        // L1677 — sec_admin replays own op cleanly
        const secReplay = await triggerGovernanceEvent(tx, secU, { idempotencyKey: 'b2-sec-m', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'move', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { targetFolderId: dstFolderId } });
        expect('replayed' in secReplay && secReplay.replayed).toBe(true);

        // Editor triggers tag op -> L3199 other user denied getGovernanceOperation
        const edTag = await triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-ed-tag', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['t1'] } });
        if (!('operation' in edTag)) throw new Error('expected edTag op');
        expect(await getGovernanceOperation(tx, otU, edTag.operation.id)).toMatchObject({ denied: true, status: 403 });

        // L1677 / L1679 — editor loses preview ACL then replays -> 403
        await tx.deleteFrom('permissions').where('tenant_id', '=', tenant).where('id', '=', editorPermId).execute();
        expect(await triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-ed-tag', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['t1'] } })).toMatchObject({ denied: true, status: 403 });
        await tx.insertInto('permissions').values({ id: editorPermId, tenant_id: tenant, target_type: 'folder', target_id: srcFolderId, grantee_type: 'user', grantee_id: editorId, role: 'editor', granted_by: secAdminId }).execute();

        // L1669 — editor suspended then replays -> 403
        await tx.updateTable('users').set({ status: 'suspended' }).where('tenant_id', '=', tenant).where('id', '=', editorId).execute();
        expect(await triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-ed-tag', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['t1'] } })).toMatchObject({ denied: true, status: 403 });
        await tx.updateTable('users').set({ status: 'active' }).where('tenant_id', '=', tenant).where('id', '=', editorId).execute();
      });

      // L1166 — requester suspended before approval commit
      await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
        const op = await triggerGovernanceEvent(tx, edU, { idempotencyKey: 'b2-app-su', triggerEvent: 'file.uploaded', targetFileId: fileId, purpose: 'tag', definitionId: 'b2-wf', definitionRevision: 1, actionPayload: { tags: ['su'] } });
        if (!('approval' in op) || !op.approval) throw new Error('expected approval');
        await tx.updateTable('users').set({ status: 'suspended' }).where('tenant_id', '=', tenant).where('id', '=', editorId).execute();
        await expect(
          decideGovernanceApproval(tx, secU, { requestId: op.approval.id, decision: 'approved' })
        ).resolves.toMatchObject({
          operation: {
            status: 'refused',
            failureReason: expect.stringContaining('REQUESTER_AUTHZ_REVOKED'),
          },
        });
        await tx.updateTable('users').set({ status: 'active' }).where('tenant_id', '=', tenant).where('id', '=', editorId).execute();
      });

      // L1221 (move) & L1435 (quarantine) — destination write ACL revoked before approval commit
      for (const purpose of ['move', 'quarantine'] as const) {
        await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
          const actionPayload = purpose === 'move' ? { targetFolderId: dstFolderId } : { targetFolderId: dstFolderId, reasonCode: 'Q' };
          const op = await triggerGovernanceEvent(tx, edU, { idempotencyKey: `b2-app-dst-${purpose}`, triggerEvent: 'file.uploaded', targetFileId: fileId, purpose, definitionId: 'b2-wf', definitionRevision: 1, actionPayload });
          if (!('approval' in op) || !op.approval) throw new Error('expected approval');
          await tx.updateTable('permissions').set({ role: 'viewer' }).where('tenant_id', '=', tenant).where('id', '=', dstEditorPermId).execute();
          const dec = await decideGovernanceApproval(tx, secU, { requestId: op.approval.id, decision: 'approved' });
          expect('operation' in dec && dec.operation.status).toBe('refused');
          await tx.updateTable('permissions').set({ role: 'editor' }).where('tenant_id', '=', tenant).where('id', '=', dstEditorPermId).execute();
        });
      }

      // L1156 — approver suspended concurrently under READ COMMITTED between decideGovernanceApproval L2372 and executeHostBusinessCommitInTx L1155
      {
        let approvalId = '';
        await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
          const op = await triggerGovernanceEvent(tx, edU, {
            idempotencyKey: 'b2-app-approver-revoked',
            triggerEvent: 'file.uploaded',
            targetFileId: fileId,
            purpose: 'tag',
            definitionId: 'b2-wf',
            definitionRevision: 1,
            actionPayload: { tags: ['approver-revoked'] },
          });
          if (!('approval' in op) || !op.approval) throw new Error('expected approval for approver-revoked');
          approvalId = op.approval.id;
        });
        let suspendedApproverInHook = false;
        const usersQueryIds = new Set<string>();
        const suspendApproverPlugin: KyselyPlugin = {
          transformQuery(args) {
            if (!suspendedApproverInHook && JSON.stringify(args.node).includes('"users"')) {
              usersQueryIds.add(args.queryId.queryId);
            }
            return args.node;
          },
          async transformResult(args) {
            if (usersQueryIds.delete(args.queryId.queryId) && !suspendedApproverInHook) {
              const firstRow = args.result.rows[0] as { id?: string } | undefined;
              if (firstRow?.id === secAdminId) {
                suspendedApproverInHook = true;
                await withTenantTransaction(appDbHandle.db, tenant, (stx) =>
                  stx
                    .updateTable('users')
                    .set({ status: 'suspended' })
                    .where('tenant_id', '=', tenant)
                    .where('id', '=', secAdminId)
                    .execute()
                );
              }
            }
            return args.result;
          },
        };
        try {
          await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
            await expect(
              decideGovernanceApproval(tx.withPlugin(suspendApproverPlugin), secU, {
                requestId: approvalId,
                decision: 'approved',
              })
            ).resolves.toMatchObject({
              operation: {
                status: 'refused',
                failureReason: expect.stringContaining('APPROVER_AUTHZ_REVOKED'),
              },
            });
          });
          expect(suspendedApproverInHook).toBe(true);
        } finally {
          await withTenantTransaction(appDbHandle.db, tenant, (stx) =>
            stx
              .updateTable('users')
              .set({ status: 'active' })
              .where('tenant_id', '=', tenant)
              .where('id', '=', secAdminId)
              .execute()
          );
        }
      }

      // L2771 & L2783 — malformed resumed approved branch results from runDraflowStep -> 500 INVALID_WORKFLOW_STATE
      for (const mode of ['no_wait', 'wrong_op_id'] as const) {
        let approvalId = '';
        await withTenantTransaction(appDbHandle.db, tenant, async (tx) => {
          const op = await triggerGovernanceEvent(tx, edU, {
            idempotencyKey: `b2-bad-${mode}`,
            triggerEvent: 'file.uploaded',
            targetFileId: fileId,
            purpose: 'tag',
            definitionId: 'b2-wf',
            definitionRevision: 1,
            actionPayload: { tags: ['bad'] },
          });
          if (!('approval' in op) || !op.approval) throw new Error(`expected approval for ${mode}`);
          approvalId = op.approval.id;
        });
        try {
          forceResumeResult = mode;
          await expect(
            withTenantTransaction(appDbHandle.db, tenant, (tx) =>
              decideGovernanceApproval(tx, secU, { requestId: approvalId, decision: 'approved' })
            )
          ).rejects.toMatchObject({ status: 500, code: 'INVALID_WORKFLOW_STATE' });
        } finally {
          forceResumeResult = null;
        }
      }
    });
  }
);
