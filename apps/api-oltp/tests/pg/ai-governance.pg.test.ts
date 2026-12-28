import crypto from 'node:crypto';
import type { KyselyPlugin } from 'kysely';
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
  createAiModelRuntime,
  type AiModelRoute,
} from '../../src/domain/ai-egress-guard.js';
import {
  buildRetracedEventPayload,
  resolveRetracedCrud,
} from '../../src/observability/retraced-publisher.js';
import {
  classifyFileWithAiGuard,
  decideAiClassificationSuggestion,
  manualClassifyFile,
} from '../../src/repositories/ai-governance-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_ai_gov';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

const LOCAL_ROUTE: AiModelRoute = {
  id: 'local-ollama',
  zone: 'local_closed',
  baseUrl: 'http://127.0.0.1:11434/v1',
  model: 'qwen2.5:14b-instruct',
};

const EXTERNAL_ROUTE: AiModelRoute = {
  id: 'ext-approved',
  zone: 'external_cloud',
  baseUrl: 'https://llm.approved.example.com/v1',
  model: 'cloud-safe',
  region: 'ap-northeast-1',
  contractId: 'zdr-2026',
  zeroDataRetention: true,
};

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function authHeaders(tenantId: string, userId: string): Record<string, string> {
  return {
    'X-Oltp-Tenant-Id': tenantId,
    'X-Oltp-User-Id': userId,
    'Content-Type': 'application/json',
  };
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Phase 5: AI-01 / AI-02 / AI-03 governance & egress guard (PG + FORCE RLS)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;

  const tenantA = `tenant-ai-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `tenant-ai-b-${crypto.randomUUID().slice(0, 8)}`;
  const ownerA = 'u-ai-owner-a';
  const viewerA = 'u-ai-viewer-a';
  const ownerB = 'u-ai-owner-b';

  let confFolderId = '';
  let normalFolderId = '';
  const confFileId = crypto.randomUUID();
  const childOfConfId = crypto.randomUUID();
  const unsetFileId = crypto.randomUUID();
  const publicFileId = crypto.randomUUID();
  const quarantinedFileId = crypto.randomUUID();
  const viewerPermId = crypto.randomUUID();

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool);
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantA, name: 'AI Gov Org A', slug: tenantA })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({
          tenant_id: tenantA,
          ai_classification_mode: 'content_excerpt',
          ai_allow_internal_external_cloud: true,
          ai_allow_public_external_cloud: true,
          ai_auto_apply_threshold: 0.85,
          ai_approved_external_regions: ['ap-northeast-1'],
          ai_max_concurrent_requests: 4,
          ai_daily_request_budget: 20,
        })
        .execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: ownerA,
            tenant_id: tenantA,
            email: 'owner@aigov.test',
            display_name: 'Owner A',
            role: 'sys_admin',
            user_type: 'member',
          },
          {
            id: viewerA,
            tenant_id: tenantA,
            email: 'viewer@aigov.test',
            display_name: 'Viewer A',
            role: 'member',
            user_type: 'member',
          },
        ])
        .execute();

      const confFld = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA,
        actorEmail: 'owner@aigov.test',
        parentId: null,
        name: 'BoardConfidential',
        classification: 'confidential',
      });
      confFolderId = confFld.folderId;

      const normalFld = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA,
        actorEmail: 'owner@aigov.test',
        parentId: null,
        name: 'General',
        classification: 'unset',
      });
      normalFolderId = normalFld.folderId;

      await tx
        .insertInto('permissions')
        .values({
          id: viewerPermId,
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: normalFolderId,
          grantee_type: 'user',
          grantee_id: viewerA,
          role: 'viewer',
          granted_by: ownerA,
        })
        .execute();

      await tx
        .insertInto('files')
        .values([
          {
            id: confFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'payroll.xlsx',
            extension: 'xlsx',
            mime_type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            size_bytes: '4096',
            upload_state: 'active',
            classification: 'confidential',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: childOfConfId,
            tenant_id: tenantA,
            folder_id: confFolderId,
            name: 'unlabeled-board-note.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '256',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: unsetFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'draft.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '128',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: publicFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'brochure.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '512',
            upload_state: 'active',
            classification: 'public',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: quarantinedFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'infected.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '64',
            upload_state: 'active',
            classification: 'internal',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
        ])
        .execute();

      await tx
        .insertInto('file_tags')
        .values({
          tenant_id: tenantA,
          file_id: quarantinedFileId,
          tag: 'quarantined',
          applied_by: ownerA,
        })
        .execute();
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantB, name: 'AI Gov Org B', slug: tenantB })
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: ownerB,
          tenant_id: tenantB,
          email: 'owner@b.test',
          display_name: 'Owner B',
          role: 'sys_admin',
          user_type: 'member',
        })
        .execute();
    });
  });

  afterAll(async () => {
    await dbHandle?.close().catch(() => undefined);
    await adminPool?.end().catch(() => undefined);
  });

  it('AC-30 / AC-31: blocks external egress for confidential file, confidential ancestor, and unset excerpt with zero PII leak in audit', async () => {
    let externalCalls = 0;
    const extOnlyRuntime = createAiModelRuntime(
      { routes: [EXTERNAL_ROUTE] },
      (async () => {
        externalCalls += 1;
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'public',
                    confidence: 0.99,
                    reason: 'external',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      aiRuntime: extOnlyRuntime,
    });

    const sensitiveExcerpt = 'SECRET_SALARY_SSN_123-45-6789';
    for (const fileId of [confFileId, childOfConfId, unsetFileId]) {
      const res = await app.request(`/v1/oltp/files/${fileId}/ai-classify`, {
        method: 'POST',
        headers: authHeaders(tenantA, ownerA),
        body: JSON.stringify({
          operationId: `op-block-${fileId}`,
          excerpt: sensitiveExcerpt,
        }),
      });
      expect(res.status).toBe(403);
      const body = (await res.json()) as { code: string };
      expect(body.code).toBe('AI_EXTERNAL_EGRESS_BLOCKED');
    }
    expect(externalCalls).toBe(0);

    // Unauthorized viewer, cross-tenant user, and quarantined file blocked BEFORE LLM call
    const viewerRes = await app.request(`/v1/oltp/files/${publicFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantA, viewerA),
      body: JSON.stringify({ operationId: 'op-viewer-deny' }),
    });
    expect(viewerRes.status).toBe(403);

    const crossTenantRes = await app.request(`/v1/oltp/files/${publicFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantB, ownerB),
      body: JSON.stringify({ operationId: 'op-xtenant-deny' }),
    });
    expect(crossTenantRes.status).toBe(404);

    const quarRes = await app.request(`/v1/oltp/files/${quarantinedFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ operationId: 'op-quar-deny' }),
    });
    expect(quarRes.status).toBe(403);
    expect(externalCalls).toBe(0);

    // Verify audit_logs and outbox_events recorded block with ZERO raw excerpt leak
    const audits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'ai.egress_blocked')
        .execute()
    );
    expect(audits.length).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(audits)).not.toContain(sensitiveExcerpt);

    // FORCE RLS check: tenant B sees zero suggestions/ledger rows from tenant A
    const tenantBLedger = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('ai_usage_ledger').select('id').execute()
    );
    expect(tenantBLedger).toEqual([]);
  });

  it('AC-30 / AC-32: routes confidential to local_closed, never auto-applies public, replays idempotently, discards stale authz, and allows manual classification when AI is down', async () => {
    let localCalls = 0;
    let externalCalls = 0;
    const runtime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE, EXTERNAL_ROUTE] },
      (async (url: string | URL) => {
        if (String(url).startsWith(EXTERNAL_ROUTE.baseUrl)) {
          externalCalls += 1;
          throw new Error('external must not be called');
        }
        localCalls += 1;
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'public',
                    confidence: 1.0,
                    reason: 'Looks like a public doc',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      aiRuntime: runtime,
    });

    // 1. Unset file classified via local_closed -> model says 'public' 1.0 -> MUST stay pending_review (never auto-apply public!)
    const res1 = await app.request(`/v1/oltp/files/${unsetFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({
        operationId: 'op-local-idemp-1',
        excerpt: 'internal draft text',
      }),
    });
    expect(res1.status).toBe(201);
    const s1 = (await res1.json()) as {
      id: string;
      status: string;
      autoApplied: boolean;
      destinationZone: string;
      suggestedLabel: string;
    };
    expect(s1.destinationZone).toBe('local_closed');
    expect(s1.suggestedLabel).toBe('public');
    expect(s1.status).toBe('pending_review');
    expect(s1.autoApplied).toBe(false);
    expect(localCalls).toBe(1);
    expect(externalCalls).toBe(0);

    // 2. Idempotent replay returns same suggestion without calling model again
    const resReplay = await app.request(`/v1/oltp/files/${unsetFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ operationId: 'op-local-idemp-1' }),
    });
    expect(resReplay.status).toBe(200);
    const sReplay = (await resReplay.json()) as { id: string; replayed?: boolean };
    expect(sReplay.id).toBe(s1.id);
    expect(sReplay.replayed).toBe(true);
    expect(localCalls).toBe(1);

    // 3. Stale/revoked check during inference discards suggestion cleanly (`SEC-08`)
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        {
          id: ownerA,
          tenantId: tenantA,
          email: 'owner@aigov.test',
          role: 'sys_admin',
          userType: 'member',
          status: 'active',
        },
        {
          fileId: unsetFileId,
          operationId: 'op-stale-version-test',
          excerpt: 'check stale',
        },
        {
          aiRuntime: runtime,
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
              await tx
                .updateTable('files')
                .set({ version: '2' })
                .where('tenant_id', '=', tenantA)
                .where('id', '=', unsetFileId)
                .execute();
            });
          },
        }
      )
    ).rejects.toMatchObject({ code: 'STALE_CONTEXT', status: 409 });

    // Verify stale_discarded ledger & audit rows actually COMMITTED (not rolled back!)
    const staleLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select(['outcome', 'destination_zone', 'route_id'])
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', 'op-stale-version-test')
        .executeTakeFirst()
    );
    expect(staleLedger).toEqual({
      outcome: 'stale_discarded',
      destination_zone: 'local_closed',
      route_id: LOCAL_ROUTE.id,
    });
    const staleAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'ai.suggestion_discarded_stale')
        .executeTakeFirst()
    );
    expect(staleAudit).toEqual({
      action: 'ai.suggestion_discarded_stale',
      status: 'blocked',
    });

    // 4. Stale suggestion cannot be accepted by human after file version changed
    const decideStaleRes = await app.request(`/v1/oltp/ai/suggestions/${s1.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'accept', expectedVersion: '2' }),
    });
    expect(decideStaleRes.status).toBe(409);

    // 5. AI-03: manual classification works even with NO aiRuntime configured!
    const noAiApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
    });
    // Cannot downgrade beneath confidential parent folder floor
    const floorViolation = await noAiApp.request(`/v1/oltp/files/${childOfConfId}/classification`, {
      method: 'PATCH',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ classification: 'public', expectedVersion: '1' }),
    });
    expect(floorViolation.status).toBe(409);

    // Seed file_objects mapping for version 2 and ensure manual classification carries it forward to version 3
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('file_objects')
        .values({
          tenant_id: tenantA,
          file_id: unsetFileId,
          file_version: '2',
          object_key: `${tenantA}/files/${unsetFileId}/v2.bin`,
          content_sha256: 'a'.repeat(64),
          size_bytes: '128',
          created_by: ownerA,
        })
        .execute()
    );

    const manualOk = await noAiApp.request(`/v1/oltp/files/${unsetFileId}/classification`, {
      method: 'PATCH',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ classification: 'internal', expectedVersion: '2' }),
    });
    expect(manualOk.status).toBe(200);
    const manualBody = (await manualOk.json()) as { classification: string; version: string };
    expect(manualBody.classification).toBe('internal');
    expect(manualBody.version).toBe('3');

    const carriedManual = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select(['file_version', 'object_key', 'content_sha256', 'size_bytes'])
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', unsetFileId)
        .where('file_version', '=', '3')
        .executeTakeFirst()
    );
    expect(carriedManual).toEqual({
      file_version: '3',
      object_key: `${tenantA}/files/${unsetFileId}/v2.bin`,
      content_sha256: 'a'.repeat(64),
      size_bytes: '128',
    });

    const manualClassifyAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'file.classification_updated')
        .where('target_id', '=', unsetFileId)
        .execute()
    );
    expect(manualClassifyAudit).toHaveLength(1);
    expect(manualClassifyAudit[0]?.status).toBe('allowed');
  });

  it('PR #25 Codex regressions: carries forward file_objects on auto-apply & accept, rejects cross-file opId race, and blocks deleted-ancestor mutations', async () => {
    const autoApplyFileId = `file-auto-${crypto.randomUUID().slice(0, 8)}`;
    const acceptFileId = `file-acc-${crypto.randomUUID().slice(0, 8)}`;
    const delParentFileId = `file-delp-${crypto.randomUUID().slice(0, 8)}`;
    let delFolderId = '';

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const delFld = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA,
        actorEmail: 'owner@aigov.test',
        parentId: null,
        name: 'ToBeDeletedFolder',
        classification: 'unset',
      });
      delFolderId = delFld.folderId;

      await tx
        .updateTable('tenant_policies')
        .set({ ai_auto_apply_threshold: 0.85 })
        .where('tenant_id', '=', tenantA)
        .execute();

      await tx
        .insertInto('files')
        .values([
          {
            id: autoApplyFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'auto.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '64',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: acceptFileId,
            tenant_id: tenantA,
            folder_id: normalFolderId,
            name: 'accept.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '64',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
          {
            id: delParentFileId,
            tenant_id: tenantA,
            folder_id: delFolderId,
            name: 'under-deleted.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '64',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: null,
            version: '1',
            created_by: ownerA,
            updated_by: ownerA,
            deleted_at: null,
          },
        ])
        .execute();

      await tx
        .insertInto('file_objects')
        .values([
          {
            tenant_id: tenantA,
            file_id: autoApplyFileId,
            file_version: '1',
            object_key: `${tenantA}/files/${autoApplyFileId}/v1.bin`,
            content_sha256: 'b'.repeat(64),
            size_bytes: '64',
            created_by: ownerA,
          },
          {
            tenant_id: tenantA,
            file_id: acceptFileId,
            file_version: '1',
            object_key: `${tenantA}/files/${acceptFileId}/v1.bin`,
            content_sha256: 'c'.repeat(64),
            size_bytes: '64',
            created_by: ownerA,
          },
        ])
        .execute();

      // Direct owner grant on delParentFileId so resolveTargetAccess still sees direct capabilities after ancestor soft-delete
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-delp-${crypto.randomUUID().slice(0, 8)}`,
          tenant_id: tenantA,
          target_type: 'file',
          target_id: delParentFileId,
          grantee_type: 'user',
          grantee_id: ownerA,
          role: 'owner',
          granted_by: ownerA,
        })
        .execute();
    });

    const ownerUser = {
      id: ownerA,
      tenantId: tenantA,
      email: 'owner@aigov.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    const makeLocalRuntime = (suggestedLabel: 'confidential' | 'internal' | 'public', confidence: number) =>
      createAiModelRuntime(
        { routes: [LOCAL_ROUTE] },
        (async () =>
          new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      suggestedLabel,
                      confidence,
                      reason: 'test reason',
                    }),
                  },
                },
              ],
            }),
            { status: 200 }
          )) as typeof fetch
      );

    // 1. Auto-apply carries forward file_objects from v1 to v2
    const autoRes = await classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: autoApplyFileId, operationId: 'op-auto-carry-1', excerpt: 'secret salary' },
      { aiRuntime: makeLocalRuntime('confidential', 0.95) }
    );
    expect(autoRes.status).toBe('auto_applied');
    const carriedAuto = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select(['file_version', 'object_key'])
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', autoApplyFileId)
        .where('file_version', '=', '2')
        .executeTakeFirst()
    );
    expect(carriedAuto).toEqual({
      file_version: '2',
      object_key: `${tenantA}/files/${autoApplyFileId}/v1.bin`,
    });

    // 2. Suggestion accept carries forward file_objects from v1 to v2
    const pendingRes = await classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: acceptFileId, operationId: 'op-accept-carry-1', excerpt: 'internal doc' },
      { aiRuntime: makeLocalRuntime('internal', 0.6) }
    );
    expect(pendingRes.status).toBe('pending_review');

    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
    });
    const acceptHttp = await app.request(`/v1/oltp/ai/suggestions/${pendingRes.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'accept', expectedVersion: '1' }),
    });
    expect(acceptHttp.status).toBe(200);
    const carriedAccept = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select(['file_version', 'object_key'])
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', acceptFileId)
        .where('file_version', '=', '2')
        .executeTakeFirst()
    );
    expect(carriedAccept).toEqual({
      file_version: '2',
      object_key: `${tenantA}/files/${acceptFileId}/v1.bin`,
    });

    // 3. Concurrent duplicate operationId bound to another file MUST throw 409 OPERATION_ID_CONFLICT
    const raceOpId = 'op-race-cross-file';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: raceOpId, excerpt: 'my file' },
        {
          aiRuntime: makeLocalRuntime('internal', 0.7),
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
              await tx
                .insertInto('ai_classification_suggestions')
                .values({
                  id: `sug-other-${crypto.randomUUID().slice(0, 8)}`,
                  tenant_id: tenantA,
                  operation_id: raceOpId,
                  file_id: autoApplyFileId,
                  file_version: '2',
                  suggested_label: 'confidential',
                  confidence: 0.99,
                  reason: 'SECRET_OTHER_FILE_REASON',
                  data_scope: 'confidential_local_only',
                  destination_zone: 'local_closed',
                  route_id: LOCAL_ROUTE.id,
                  model_name: LOCAL_ROUTE.model,
                  status: 'pending_review',
                  requested_by: ownerA,
                })
                .execute();
            });
          },
        }
      )
    ).rejects.toMatchObject({ code: 'OPERATION_ID_CONFLICT', status: 409 });

    const raceLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('outcome')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', raceOpId)
        .executeTakeFirst()
    );
    expect(raceLedger?.outcome).toBe('stale_discarded');

    // 4. Soft-deleted ancestor with direct file owner grant blocks manual classification and suggestion decision
    const delPending = await classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: delParentFileId, operationId: 'op-del-ancestor-sug', excerpt: 'pending before delete' },
      { aiRuntime: makeLocalRuntime('internal', 0.6) }
    );
    expect(delPending.status).toBe('pending_review');

    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', delFolderId)
        .execute()
    );

    const manualDelAncestor = await app.request(`/v1/oltp/files/${delParentFileId}/classification`, {
      method: 'PATCH',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ classification: 'internal', expectedVersion: '1' }),
    });
    expect(manualDelAncestor.status).toBe(404);

    const decideDelAncestorAccept = await app.request(`/v1/oltp/ai/suggestions/${delPending.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'accept', expectedVersion: '1' }),
    });
    expect(decideDelAncestorAccept.status).toBe(404);

    const decideDelAncestorReject = await app.request(`/v1/oltp/ai/suggestions/${delPending.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'reject', expectedVersion: '1' }),
    });
    expect(decideDelAncestorReject.status).toBe(404);

    // 5. sync_changes published for all 3 classification version-increment paths (manual, auto-apply, accept)
    const syncRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['entity_type', 'entity_id', 'action', 'payload_json'])
        .where('tenant_id', '=', tenantA)
        .where('entity_id', 'in', [unsetFileId, autoApplyFileId, acceptFileId])
        .orderBy('seq', 'asc')
        .execute()
    );
    expect(syncRows).toEqual(
      expect.arrayContaining([
        {
          entity_type: 'file',
          entity_id: unsetFileId,
          action: 'file.updated',
          payload_json: { version: '3', reason: 'classification', classification: 'internal' },
        },
        {
          entity_type: 'file',
          entity_id: autoApplyFileId,
          action: 'file.updated',
          payload_json: { version: '2', reason: 'classification', classification: 'confidential' },
        },
        {
          entity_type: 'file',
          entity_id: acceptFileId,
          action: 'file.updated',
          payload_json: { version: '2', reason: 'classification', classification: 'internal' },
        },
      ])
    );

    // 6. Classification context uses file uploader's email (created_by), not requesting editor's email
    const editorA = `u-editor-${crypto.randomUUID().slice(0, 8)}`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: editorA,
          tenant_id: tenantA,
          email: 'editor@aigov.test',
          display_name: 'Editor A',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: `perm-ed-${crypto.randomUUID().slice(0, 8)}`,
          tenant_id: tenantA,
          target_type: 'file',
          target_id: acceptFileId,
          grantee_type: 'user',
          grantee_id: editorA,
          role: 'editor',
          granted_by: ownerA,
        })
        .execute();
    });

    const capturedBodies: string[] = [];
    const capturingRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async (_url: string | URL, init?: RequestInit) => {
        capturedBodies.push(String(init?.body ?? ''));
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.6,
                    reason: 'provenance check',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    await classifyFileWithAiGuard(
      dbHandle.db,
      {
        id: editorA,
        tenantId: tenantA,
        email: 'editor@aigov.test',
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      { fileId: acceptFileId, operationId: 'op-uploader-provenance-1' },
      { aiRuntime: capturingRuntime }
    );
    expect(capturedBodies).toHaveLength(1);
    expect(capturedBodies[0]).toContain('owner@aigov.test');
    expect(capturedBodies[0]).not.toContain('editor@aigov.test');

    // 7. stale_discarded ledger entries count against ai_daily_request_budget
    const counts = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const nonStale = await tx
        .selectFrom('ai_usage_ledger')
        .select((eb) => eb.fn.countAll<string>().as('cnt'))
        .where('tenant_id', '=', tenantA)
        .where('outcome', 'in', ['pending', 'allowed', 'failed'])
        .executeTakeFirstOrThrow();
      const totalWithStale = await tx
        .selectFrom('ai_usage_ledger')
        .select((eb) => eb.fn.countAll<string>().as('cnt'))
        .where('tenant_id', '=', tenantA)
        .where('outcome', 'in', ['pending', 'allowed', 'failed', 'stale_discarded'])
        .executeTakeFirstOrThrow();
      await tx
        .updateTable('tenant_policies')
        .set({ ai_daily_request_budget: Number(totalWithStale.cnt) })
        .where('tenant_id', '=', tenantA)
        .execute();
      return {
        nonStale: Number(nonStale.cnt),
        totalWithStale: Number(totalWithStale.cnt),
      };
    });
    expect(counts.totalWithStale).toBeGreaterThan(counts.nonStale);

    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: 'op-budget-includes-stale-1' },
        { aiRuntime: makeLocalRuntime('internal', 0.6) }
      )
    ).rejects.toMatchObject({ code: 'AI_BUDGET_EXCEEDED', status: 429 });

    // Restore daily budget for Round-3 Codex regression checks
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('tenant_policies')
        .set({ ai_daily_request_budget: 1000 })
        .where('tenant_id', '=', tenantA)
        .execute()
    );

    // 8. Concurrent overlapping requests sharing the same operationId reserve it before inference
    let overlapCalls = 0;
    let releaseInference!: () => void;
    const inferenceGate = new Promise<void>((resolve) => {
      releaseInference = resolve;
    });
    let markInferenceStarted!: () => void;
    const inferenceStarted = new Promise<void>((resolve) => {
      markInferenceStarted = resolve;
    });
    const gatedRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () => {
        overlapCalls += 1;
        markInferenceStarted();
        await inferenceGate;
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.6,
                    reason: 'gated ok',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    const overlapOpId = 'op-overlap-reserve-1';
    const firstPromise = classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: acceptFileId, operationId: overlapOpId },
      { aiRuntime: gatedRuntime }
    );
    await inferenceStarted;

    // Second request for SAME file while first is in-flight -> 409 OPERATION_IN_PROGRESS
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: overlapOpId },
        { aiRuntime: gatedRuntime }
      )
    ).rejects.toMatchObject({ code: 'OPERATION_IN_PROGRESS', status: 409 });

    // Request for DIFFERENT file while first is in-flight -> 409 OPERATION_ID_CONFLICT
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: autoApplyFileId, operationId: overlapOpId },
        { aiRuntime: gatedRuntime }
      )
    ).rejects.toMatchObject({ code: 'OPERATION_ID_CONFLICT', status: 409 });

    releaseInference();
    const firstRes = await firstPromise;
    expect(firstRes.status).toBe('pending_review');
    expect(overlapCalls).toBe(1);

    const overlapLedgers = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('outcome')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', overlapOpId)
        .execute()
    );
    expect(overlapLedgers).toEqual([{ outcome: 'allowed' }]);

    // 9. Sequential retry after temporary 503 failure succeeds with distinct outbox event identities
    let flakyAttempt = 0;
    const flakyRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () => {
        flakyAttempt += 1;
        if (flakyAttempt === 1) {
          return new Response('temporary outage', { status: 503 });
        }
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.65,
                    reason: 'recovered',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    const retryOpId = 'op-retry-after-503';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: retryOpId },
        { aiRuntime: flakyRuntime }
      )
    ).rejects.toMatchObject({ status: 503 });

    const retryOk = await classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: acceptFileId, operationId: retryOpId },
      { aiRuntime: flakyRuntime }
    );
    expect(retryOk.status).toBe('pending_review');
    expect(flakyAttempt).toBe(2);

    const retryOutboxRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('outbox_events')
        .select(['operation_id', 'event_type'])
        .where('tenant_id', '=', tenantA)
        .where('operation_id', 'like', `${retryOpId}:%`)
        .orderBy('created_at', 'asc')
        .execute()
    );
    expect(retryOutboxRows.length).toBe(2);
    expect(retryOutboxRows[0]?.event_type).toBe('ai.classification_failed');
    expect(retryOutboxRows[1]?.event_type).toBe('ai.classification_suggested');
    expect(retryOutboxRows[0]?.operation_id).not.toBe(retryOutboxRows[1]?.operation_id);

    // 10. Pre-dispatch concurrency limit rejection releases pending ledger reservation (no budget charge)
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('tenant_policies')
        .set({ ai_max_concurrent_requests: 1 })
        .where('tenant_id', '=', tenantA)
        .execute()
    );
    let releaseConc!: () => void;
    const concGate = new Promise<void>((resolve) => {
      releaseConc = resolve;
    });
    let markConcStarted!: () => void;
    const concStarted = new Promise<void>((resolve) => {
      markConcStarted = resolve;
    });
    const concRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () => {
        markConcStarted();
        await concGate;
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.6,
                    reason: 'conc ok',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );
    const concHold = classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: acceptFileId, operationId: 'op-conc-hold-1' },
      { aiRuntime: concRuntime }
    );
    await concStarted;

    const concRejectedOpId = 'op-conc-rejected-1';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: concRejectedOpId },
        { aiRuntime: concRuntime }
      )
    ).rejects.toMatchObject({ code: 'AI_CONCURRENCY_LIMIT_EXCEEDED', status: 429 });

    const rejectedLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', concRejectedOpId)
        .execute()
    );
    expect(rejectedLedger).toEqual([]);

    const rejectedAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', concRejectedOpId)
        .executeTakeFirst()
    );
    expect(rejectedAudit).toEqual({
      action: 'ai.concurrency_limited',
      status: 'blocked',
    });

    releaseConc();
    await concHold;

    // 11. All emitted Retraced outbox rows and all AI audit action names map cleanly via retraced-publisher
    const expectedAiActions = [
      'ai.classification_disabled',
      'ai.budget_exceeded',
      'ai.egress_blocked',
      'ai.classification_failed',
      'ai.concurrency_limited',
      'ai.suggestion_discarded_stale',
      'ai.classification_suggested',
      'ai.classification_auto_applied',
      'ai.classification_suggestion_accepted',
      'ai.classification_suggestion_rejected',
      'file.classification_updated',
    ];
    for (const action of expectedAiActions) {
      expect(resolveRetracedCrud(action), `missing Retraced CRUD mapping for ${action}`).toBeDefined();
    }

    // Verify ai.classification_disabled writes audit_logs + outbox_events cleanly
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('tenant_policies')
        .set({ ai_classification_mode: 'disabled' })
        .where('tenant_id', '=', tenantA)
        .execute()
    );
    try {
      await expect(
        classifyFileWithAiGuard(
          dbHandle.db,
          ownerUser,
          { fileId: acceptFileId, operationId: `op-ai-disabled-${crypto.randomUUID()}` },
          { aiRuntime: makeLocalRuntime('internal', 0.6) }
        )
      ).rejects.toMatchObject({ code: 'AI_CLASSIFICATION_DISABLED', status: 403 });
    } finally {
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .updateTable('tenant_policies')
          .set({ ai_classification_mode: 'content_excerpt' })
          .where('tenant_id', '=', tenantA)
          .execute()
      );
    }

    const retracedRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantA)
        .where('sink', '=', 'retraced')
        .execute()
    );
    expect(retracedRows.length).toBeGreaterThanOrEqual(8);
    for (const row of retracedRows) {
      const built = buildRetracedEventPayload(row);
      expect(built.ok, `failed to build Retraced payload for ${row.event_type}`).toBe(true);
    }

    // Assert corresponding audit_logs rows persisted (not just outbox_events)
    const aiAuditRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .execute()
    );
    const aiAuditActions = new Set(aiAuditRows.map((r) => r.action));
    for (const expectedAction of [
      'ai.classification_disabled',
      'ai.budget_exceeded',
      'ai.classification_failed',
      'ai.classification_suggested',
      'ai.classification_suggestion_accepted',
    ]) {
      expect(aiAuditActions.has(expectedAction), `missing audit_logs action ${expectedAction}`).toBe(true);
    }

    // 12. Audit capacity check fails fast BEFORE inference and recovers Phase 3 rollback reservations
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('tenant_policies')
        .set({ ai_max_concurrent_requests: 4 })
        .where('tenant_id', '=', tenantA)
        .execute()
    );
    const currentPending = retracedRows.length;
    let capCalls = 0;
    const capRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () => {
        capCalls += 1;
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.6,
                    reason: 'cap ok',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    // Pre-dispatch halt: maxPending <= currentPending -> rejected BEFORE model call, no ledger row
    const preHaltOpId = 'op-cap-pre-halt-1';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: preHaltOpId },
        {
          aiRuntime: capRuntime,
          auditCapacityPolicy: { maxPendingCount: currentPending, enforceWriteHalt: true },
        }
      )
    ).rejects.toMatchObject({ name: 'AuditCapacityExceededError' });
    expect(capCalls).toBe(0);
    const preHaltLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', preHaltOpId)
        .execute()
    );
    expect(preHaltLedger).toEqual([]);

    // Phase 3 rollback recovery: backlog fills during inference -> Phase 3 throws AuditCapacityExceededError,
    // ledger row recovers from 'pending' -> 'failed', and subsequent retry succeeds cleanly!
    const recoveryOpId = 'op-cap-phase3-recover-1';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: recoveryOpId },
        {
          aiRuntime: capRuntime,
          auditCapacityPolicy: { maxPendingCount: currentPending + 1, enforceWriteHalt: true },
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
              tx
                .insertInto('outbox_events')
                .values({
                  id: `ob-fill-${crypto.randomUUID().slice(0, 8)}`,
                  tenant_id: tenantA,
                  operation_id: `fill-${crypto.randomUUID().slice(0, 8)}`,
                  sink: 'retraced',
                  event_type: 'file.updated',
                  payload_json: {},
                  scope_snapshot_json: {
                    tenantId: tenantA,
                    targetType: 'file',
                    targetId: acceptFileId,
                    actorId: ownerA,
                    classification: 'internal',
                    capturedAt: new Date().toISOString(),
                  },
                  status: 'pending',
                  attempts: 0,
                  max_attempts: 5,
                })
                .execute()
            );
          },
        }
      )
    ).rejects.toMatchObject({ name: 'AuditCapacityExceededError' });

    const recoveredLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('outcome')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', recoveryOpId)
        .execute()
    );
    expect(recoveredLedger).toEqual([{ outcome: 'failed' }]);

    const retryRecovered = await classifyFileWithAiGuard(
      dbHandle.db,
      ownerUser,
      { fileId: acceptFileId, operationId: recoveryOpId },
      { aiRuntime: capRuntime }
    );
    expect(retryRecovered.status).toBe('pending_review');

    // 13. Phase 2 dispatch-error bookkeeping recovery when Retraced backlog fills during inference
    const fillOutboxRow = async () =>
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .insertInto('outbox_events')
          .values({
            id: `ob-p2-${crypto.randomUUID().slice(0, 8)}`,
            tenant_id: tenantA,
            operation_id: `p2-fill-${crypto.randomUUID().slice(0, 8)}`,
            sink: 'retraced',
            event_type: 'file.updated',
            payload_json: {},
            scope_snapshot_json: {
              tenantId: tenantA,
              targetType: 'file',
              targetId: acceptFileId,
              actorId: ownerA,
              classification: 'internal',
              capturedAt: new Date().toISOString(),
            },
            status: 'pending',
            attempts: 0,
            max_attempts: 5,
          })
          .execute()
      );

    const p2PendingNow = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        tx
          .selectFrom('outbox_events')
          .select((eb) => eb.fn.countAll<string>().as('cnt'))
          .where('tenant_id', '=', tenantA)
          .where('sink', '=', 'retraced')
          .where('status', '=', 'pending')
          .executeTakeFirstOrThrow()
      )
    ).cnt;
    const p2FailRuntime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () => {
        await fillOutboxRow();
        return new Response('boom', { status: 503 });
      }) as typeof fetch
    );
    const p2RecoverOpId = 'op-p2-err-recover-1';
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: acceptFileId, operationId: p2RecoverOpId },
        {
          aiRuntime: p2FailRuntime,
          auditCapacityPolicy: { maxPendingCount: Number(p2PendingNow) + 1, enforceWriteHalt: true },
        }
      )
    ).rejects.toMatchObject({ name: 'AuditCapacityExceededError' });

    const p2RecoveredLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('outcome')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', p2RecoverOpId)
        .execute()
    );
    expect(p2RecoveredLedger).toEqual([{ outcome: 'failed' }]);
  });

  it('Phase 5 H-4 / M-1 regressions: discards stale suggestion on ancestor escalation or disabled policy, and blocks accepting suggestion on quarantined file', async () => {
    const ownerUser = {
      id: ownerA,
      tenantId: tenantA,
      email: 'owner@aigov.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const runtime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      (async () =>
        new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.99,
                    reason: 'Regression test suggestion',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        )) as typeof fetch
    );

    const escFolderId = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: ownerA,
        actorEmail: 'owner@aigov.test',
        parentId: null,
        name: `Escalate-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'internal',
      });
      return f.folderId;
    });
    const escFileId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: escFileId,
          tenant_id: tenantA,
          folder_id: escFolderId,
          name: 'esc.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '32',
          upload_state: 'active',
          classification: 'internal',
          version: '1',
          created_by: ownerA,
          updated_by: ownerA,
          deleted_at: null,
        })
        .execute();
    });

    // 1. Ancestor classification escalation between Phase 1 and Phase 3 -> 409 STALE_CONTEXT
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: escFileId, operationId: `op-h4-esc-${crypto.randomUUID().slice(0, 8)}` },
        {
          aiRuntime: runtime,
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
              await tx
                .updateTable('folders')
                .set({ classification: 'confidential' })
                .where('tenant_id', '=', tenantA)
                .where('id', '=', escFolderId)
                .execute();
            });
          },
        }
      )
    ).rejects.toMatchObject({ code: 'STALE_CONTEXT', status: 409 });

    // 2. Policy disabled between Phase 1 and Phase 3 -> 409 STALE_CONTEXT
    const disFileId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: disFileId,
          tenant_id: tenantA,
          folder_id: normalFolderId,
          name: 'dis.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '32',
          upload_state: 'active',
          classification: 'internal',
          version: '1',
          created_by: ownerA,
          updated_by: ownerA,
          deleted_at: null,
        })
        .execute();
    });
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        ownerUser,
        { fileId: disFileId, operationId: `op-h4-dis-${crypto.randomUUID().slice(0, 8)}` },
        {
          aiRuntime: runtime,
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
              await tx
                .updateTable('tenant_policies')
                .set({ ai_classification_mode: 'disabled' })
                .where('tenant_id', '=', tenantA)
                .execute();
            });
          },
        }
      )
    ).rejects.toMatchObject({ code: 'STALE_CONTEXT', status: 409 });

    // Restore policy mode and create a pending suggestion, then quarantine the file before accept (`M-1`)
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('tenant_policies')
        .set({ ai_classification_mode: 'content_excerpt', ai_auto_apply_threshold: 1.0 })
        .where('tenant_id', '=', tenantA)
        .execute();
    });

    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      aiRuntime: runtime,
    });
    const sugRes = await app.request(`/v1/oltp/files/${disFileId}/ai-classify`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ operationId: `op-m1-quar-${crypto.randomUUID().slice(0, 8)}` }),
    });
    expect(sugRes.status).toBe(201);
    const sug = (await sugRes.json()) as { id: string; status: string };
    expect(sug.status).toBe('pending_review');

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('file_tags')
        .values({
          tenant_id: tenantA,
          file_id: disFileId,
          tag: 'quarantined',
          applied_by: ownerA,
        })
        .execute();
    });

    const acceptQuarRes = await app.request(`/v1/oltp/ai/suggestions/${sug.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'accept' }),
    });
    expect(acceptQuarRes.status).toBe(403);
    expect(((await acceptQuarRes.json()) as { code?: string }).code).toBe('FILE_QUARANTINED');
  });

  it('Issue #51 Batch B-1: rejects inactive user, viewer authz, and post-lock TOCTOU revocation in ai-governance-repository', async () => {
    const tId = `t-aig-b1-${crypto.randomUUID().slice(0, 8)}`;
    const oId = `u-o-${crypto.randomUUID().slice(0, 6)}`;
    const vId = `u-v-${crypto.randomUUID().slice(0, 6)}`;
    const sId = `u-s-${crypto.randomUUID().slice(0, 6)}`;
    const fId = `f-aig-${crypto.randomUUID().slice(0, 6)}`;
    const sugId = crypto.randomUUID();
    const sugOpId = `op-sug-${crypto.randomUUID().slice(0, 6)}`;
    const toctouUserId = `u-t-${crypto.randomUUID().slice(0, 6)}`;
    const toctouPermId = crypto.randomUUID();

    await withTenantTransaction(dbHandle.db, tId, async (tx) => {
      await tx.insertInto('tenants').values({ id: tId, name: 'AI Gov B1', slug: tId }).execute();
      await tx
        .insertInto('users')
        .values([
          { id: oId, tenant_id: tId, email: 'o@aigb1.test', display_name: 'Owner', role: 'sys_admin', status: 'active' },
          { id: vId, tenant_id: tId, email: 'v@aigb1.test', display_name: 'Viewer', role: 'member', status: 'active' },
          { id: sId, tenant_id: tId, email: 's@aigb1.test', display_name: 'Susp', role: 'member', status: 'suspended' },
          { id: toctouUserId, tenant_id: tId, email: 't@aigb1.test', display_name: 'Toctou', role: 'member', status: 'active' },
        ])
        .execute();
      const folder = await createFolder(tx, {
        tenantId: tId,
        actorId: oId,
        actorEmail: 'o@aigb1.test',
        parentId: null,
        name: 'AiGovB1',
      });
      await tx
        .insertInto('permissions')
        .values([
          {
            id: crypto.randomUUID(),
            tenant_id: tId,
            target_type: 'folder',
            target_id: folder.folderId,
            grantee_type: 'user',
            grantee_id: vId,
            role: 'viewer',
            granted_by: oId,
          },
          {
            id: toctouPermId,
            tenant_id: tId,
            target_type: 'folder',
            target_id: folder.folderId,
            grantee_type: 'user',
            grantee_id: toctouUserId,
            role: 'editor',
            granted_by: oId,
          },
        ])
        .execute();
      await tx
        .insertInto('files')
        .values({
          id: fId,
          tenant_id: tId,
          folder_id: folder.folderId,
          name: 'doc.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '20',
          upload_state: 'active',
          classification: 'internal',
          version: '1',
          created_by: oId,
          updated_by: oId,
        })
        .execute();
      await tx
        .insertInto('ai_classification_suggestions')
        .values({
          id: sugId,
          tenant_id: tId,
          file_id: fId,
          file_version: '1',
          operation_id: sugOpId,
          requested_by: oId,
          suggested_label: 'confidential',
          confidence: 0.9,
          reason: 'synthetic pending suggestion',
          data_scope: 'confidential_local_only',
          destination_zone: 'local_closed',
          model_name: LOCAL_ROUTE.model,
          route_id: LOCAL_ROUTE.id,
          status: 'pending_review',
          decided_by: null,
          decided_at: null,
        })
        .execute();
    });

    const viewerUser = {
      id: vId,
      tenantId: tId,
      email: 'v@aigb1.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const suspendedUser = {
      id: sId,
      tenantId: tId,
      email: 's@aigb1.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const toctouUser = {
      id: toctouUserId,
      tenantId: tId,
      email: 't@aigb1.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const runtime = createAiModelRuntime(
      { routes: [LOCAL_ROUTE] },
      async () =>
        new Response(
          JSON.stringify({
            choices: [{ message: { content: JSON.stringify({ classification: 'internal', confidence: 0.8 }) } }],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
    );

    // ai-governance-repository.ts:107 — suspended user rejected by ensureActiveUserInTx
    await expect(
      manualClassifyFile(dbHandle.db, suspendedUser, { fileId: fId, classification: 'public' }, {})
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // ai-governance-repository.ts:362 — viewer denied pre-LLM classification even when replaying existing operationId
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        viewerUser,
        { fileId: fId, operationId: sugOpId },
        { aiRuntime: runtime }
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // ai-governance-repository.ts:1276 — viewer denied deciding pending suggestion
    await expect(
      decideAiClassificationSuggestion(
        dbHandle.db,
        viewerUser,
        { suggestionId: sugId, decision: 'accept' },
        { aiRuntime: runtime }
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // ai-governance-repository.ts:1478 — viewer denied manual classification
    await expect(
      manualClassifyFile(dbHandle.db, viewerUser, { fileId: fId, classification: 'confidential' }, {})
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // ai-governance-repository.ts:467 — post-lock accessLocked TOCTOU revocation guard (deterministic KyselyPlugin hook after files FOR SHARE, zero timers)
    let revokedAfterFileLock = false;
    const fileLockQueryIds = new Set<string>();
    const revokeAfterFileLockPlugin: KyselyPlugin = {
      transformQuery(args) {
        if (!revokedAfterFileLock && args.node.kind === 'SelectQueryNode') {
          const serialized = JSON.stringify(args.node);
          if (serialized.includes('"files"') && serialized.includes('ForShare')) {
            fileLockQueryIds.add(args.queryId.queryId);
          }
        }
        return args.node;
      },
      async transformResult(args) {
        if (fileLockQueryIds.delete(args.queryId.queryId) && !revokedAfterFileLock) {
          revokedAfterFileLock = true;
          await withTenantTransaction(dbHandle.db, tId, (tx) =>
            tx
              .deleteFrom('permissions')
              .where('tenant_id', '=', tId)
              .where('id', '=', toctouPermId)
              .execute()
          );
        }
        return args.result;
      },
    };
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db.withPlugin(revokeAfterFileLockPlugin),
        toctouUser,
        { fileId: fId, operationId: `op-t-${crypto.randomUUID().slice(0, 6)}` },
        { aiRuntime: runtime }
      )
    ).rejects.toMatchObject({ code: 'FORBIDDEN', status: 403 });
    expect(revokedAfterFileLock).toBe(true);
  });
});
