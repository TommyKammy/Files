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
import {
  createAiModelRuntime,
  type AiModelRoute,
} from '../../src/domain/ai-egress-guard.js';
import { classifyFileWithAiGuard } from '../../src/repositories/ai-governance-repository.js';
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

    // 4. Stale suggestion cannot be accepted by human after file version changed
    const decideStaleRes = await app.request(`/v1/oltp/ai/suggestions/${s1.id}/decide`, {
      method: 'POST',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ decision: 'accept' }),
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
      body: JSON.stringify({ classification: 'public' }),
    });
    expect(floorViolation.status).toBe(409);

    const manualOk = await noAiApp.request(`/v1/oltp/files/${unsetFileId}/classification`, {
      method: 'PATCH',
      headers: authHeaders(tenantA, ownerA),
      body: JSON.stringify({ classification: 'internal', expectedVersion: '2' }),
    });
    expect(manualOk.status).toBe(200);
    const manualBody = (await manualOk.json()) as { classification: string; version: string };
    expect(manualBody.classification).toBe('internal');
    expect(manualBody.version).toBe('3');
  });
});
