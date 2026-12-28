import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sql, type KyselyPlugin } from 'kysely';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
let forceFolderAiValidateWriteReject = false;
vi.mock('@accesskit/protector-json', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@accesskit/protector-json')>();
  return {
    ...actual,
    validateWrite: (...args: Parameters<typeof actual.validateWrite>) => {
      if (forceFolderAiValidateWriteReject) {
        forceFolderAiValidateWriteReject = false;
        return {
          status: 'rejected',
          reasonCode: 'SIMULATED_WRITE_REJECT',
        } as unknown as ReturnType<typeof actual.validateWrite>;
      }
      return actual.validateWrite(...args);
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
import {
  createAiModelRuntime,
  type AiModelRoute,
} from '../../src/domain/ai-egress-guard.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import {
  deleteFolderAiPolicy,
  getFileClassificationStatus,
  getFolderAiPolicyView,
  processAiClassificationJob,
  upsertFolderAiPolicy,
} from '../../src/repositories/folder-ai-policy-repository.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import { createFsSyncObjectStore } from '../../src/repositories/sync-object-store.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_folder_ai';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

const ROUTE_LOCAL: AiModelRoute = {
  id: 'local-ollama',
  zone: 'local_closed',
  baseUrl: 'http://127.0.0.1:11434/v1',
  model: 'qwen2.5:14b-instruct',
};

const ROUTE_EXT_APPROVED: AiModelRoute = {
  id: 'ext-approved',
  zone: 'external_cloud',
  baseUrl: 'https://llm-approved.example.com/v1',
  model: 'cloud-a',
  region: 'ap-northeast-1',
  contractId: 'zdr-2026-a',
  zeroDataRetention: true,
};

const ROUTE_EXT_OTHER: AiModelRoute = {
  id: 'ext-other',
  zone: 'external_cloud',
  baseUrl: 'https://llm-other.example.com/v1',
  model: 'cloud-b',
  region: 'ap-northeast-1',
  contractId: 'zdr-2026-b',
  zeroDataRetention: true,
};

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function extractCookie(res: Response, name: string): string | null {
  const header = res.headers.get('set-cookie');
  if (!header) return null;
  const re = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`);
  const match = header.match(re);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

const APP_ORIGIN = 'http://localhost:3000';
const API_ORIGIN = 'http://localhost:8787';

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Issue #3: folder AI policies, mandatory pre-transfer classification, and route allow-lists (PG + FORCE RLS)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let tempDir: string;

  const tenantA = `tenant-fai-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `tenant-fai-b-${crypto.randomUUID().slice(0, 8)}`;
  const adminA = 'u-fai-admin-a';
  const memberA = 'u-fai-member-a';
  const adminB = 'u-fai-admin-b';

  let adminSessionCookie = '';
  let memberSessionCookie = '';
  let memberReadToken = '';

  let plainFolderId = '';
  let explicitNoAiFolderId = '';
  let inheritConfNoAiFolderId = '';
  let inheritRejectNoAiFolderId = '';
  let inheritManualNoAiFolderId = '';
  let aiScopedFolderId = '';
  let aiTimeoutFolderId = '';
  let aiRaceFolderId = '';

  const calledRoutes: string[] = [];
  let failApprovedWithTimeout = false;

  const aiRuntime = createAiModelRuntime(
    {
      routes: [ROUTE_LOCAL, ROUTE_EXT_APPROVED, ROUTE_EXT_OTHER],
      fallbackOrder: {
        'ext-approved': ['ext-other', 'local-ollama'],
      },
    },
    (async (url: string | URL) => {
      const target = String(url);
      calledRoutes.push(target);
      if (failApprovedWithTimeout && target.startsWith(ROUTE_EXT_APPROVED.baseUrl)) {
        throw new Error('simulated timeout on approved route');
      }
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  suggestedLabel: 'internal',
                  confidence: 0.9,
                  reason: 'synthetic stub classification',
                }),
              },
            },
          ],
        }),
        { status: 200 }
      );
    }) as typeof fetch
  );

  let app: ReturnType<typeof createOltpApp>;

  async function bffUploadFlow(
    cookie: string,
    initBody: Record<string, unknown>,
    bytes: Uint8Array
  ): Promise<{
    initRes: Response;
    completeRes?: Response;
  }> {
    const initRes = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: {
        cookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify(initBody),
    });
    if (!initRes.ok) {
      return { initRes };
    }
    const initJson = (await initRes.json()) as {
      versionId: string;
      uploadUrl: string;
    };
    const putRes = await app.request(`${API_ORIGIN}${initJson.uploadUrl}`, {
      method: 'PUT',
      headers: {
        cookie,
        'content-type': (initBody.mimeType as string) ?? 'text/plain',
        origin: APP_ORIGIN,
      },
      body: bytes,
    });
    expect(putRes.status).toBe(200);
    const completeRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: {
        cookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        versionId: initJson.versionId,
        ...(initBody.operationId ? { operationId: initBody.operationId } : {}),
      }),
    });
    return { initRes: new Response(JSON.stringify(initJson), { status: 200 }), completeRes };
  }

  async function devLogin(userId: string): Promise<string> {
    const res = await app.request(`${API_ORIGIN}/auth/dev-login`, {
      method: 'POST',
      headers: { origin: APP_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ userId }),
    });
    expect(res.status).toBe(200);
    const token = extractCookie(res, 'files_session_local');
    expect(token).toBeTruthy();
    return `files_session_local=${encodeURIComponent(token!)}`;
  }

  beforeAll(async () => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-issue3-'));
    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool);
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));

    const store = createFsSyncObjectStore(tempDir);
    app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      allowDevAuth: true,
      devAuthTenantId: tenantA,
      syncObjectStore: store,
      aiRuntime,
      oidc: {
        appOrigin: APP_ORIGIN,
        stateCookieKey: crypto.randomBytes(32).toString('base64'),
        allowInsecureLocalCookies: true,
        providers: [],
      },
    });

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantA, name: 'Folder AI Org A', slug: tenantA })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({
          tenant_id: tenantA,
          ai_classification_mode: 'content_excerpt',
          ai_allow_internal_external_cloud: true,
          ai_allow_public_external_cloud: true,
          ai_approved_external_regions: ['ap-northeast-1'],
          ai_max_concurrent_requests: 4,
          ai_daily_request_budget: 100,
        })
        .execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: adminA,
            tenant_id: tenantA,
            email: 'admin@fai.test',
            display_name: 'Admin A',
            role: 'sys_admin',
            user_type: 'member',
          },
          {
            id: memberA,
            tenant_id: tenantA,
            email: 'member@fai.test',
            display_name: 'Member A',
            role: 'member',
            user_type: 'member',
          },
        ])
        .execute();

      const makeFld = (name: string, classification: 'unset' | 'internal' | 'confidential' = 'unset') =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name,
          classification,
        });

      plainFolderId = (await makeFld('PlainLegacy')).folderId;
      explicitNoAiFolderId = (await makeFld('ApprovedReports')).folderId;
      inheritConfNoAiFolderId = (await makeFld('BoardInherit', 'confidential')).folderId;
      inheritRejectNoAiFolderId = (await makeFld('InheritOrReject')).folderId;
      inheritManualNoAiFolderId = (await makeFld('InheritOrManual')).folderId;
      aiScopedFolderId = (await makeFld('AiScoped')).folderId;
      aiTimeoutFolderId = (await makeFld('AiTimeout')).folderId;
      aiRaceFolderId = (await makeFld('AiRace')).folderId;

      for (const folderId of [
        plainFolderId,
        explicitNoAiFolderId,
        inheritConfNoAiFolderId,
        inheritRejectNoAiFolderId,
        inheritManualNoAiFolderId,
        aiScopedFolderId,
        aiTimeoutFolderId,
        aiRaceFolderId,
      ]) {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderId,
            grantee_type: 'user',
            grantee_id: memberA,
            role: 'editor',
            granted_by: adminA,
          })
          .execute();
      }
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantB, name: 'Folder AI Org B', slug: tenantB })
        .execute();
      await tx
        .insertInto('users')
        .values({
          id: adminB,
          tenant_id: tenantB,
          email: 'admin@b.test',
          display_name: 'Admin B',
          role: 'sys_admin',
          user_type: 'member',
        })
        .execute();
    });

    adminSessionCookie = await devLogin(adminA);
    memberSessionCookie = await devLogin(memberA);

    const createdTok = await createApiToken(
      dbHandle.db,
      {
        id: memberA,
        tenantId: tenantA,
        email: 'member@fai.test',
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      {
        name: 'status-reader',
        scopes: ['files:metadata:read'],
        folderIds: [aiScopedFolderId, plainFolderId],
        includeSubfolders: false,
        expiresInDays: 7,
      },
      {}
    );
    memberReadToken = createdTok.token;
  });

  afterAll(async () => {
    await dbHandle?.close().catch(() => undefined);
    await adminPool?.end().catch(() => undefined);
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('Scenario 1: explicit_required + AI disabled rejects missing classification before session creation and calls 0 models on valid save', async () => {
    calledRoutes.length = 0;

    const putPolicy = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${explicitNoAiFolderId}`,
      {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 0,
          classificationRequirement: 'explicit_required',
          unsetFallbackAction: 'reject',
          aiMode: 'disabled',
          allowedRouteIds: [],
          autoEnqueueOnUpload: false,
        }),
      }
    );
    expect(putPolicy.status).toBe(200);

    // Web BFF upload-init without classification -> 422 before transfer & 0 sessions
    const missingBff = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: explicitNoAiFolderId,
        fileName: 'report.txt',
        mimeType: 'text/plain',
        sizeBytes: 5,
      },
      Buffer.from('hello')
    );
    expect(missingBff.initRes.status).toBe(422);
    expect(((await missingBff.initRes.json()) as { code: string }).code).toBe(
      'CLASSIFICATION_REQUIRED'
    );

    // Sync init without classification -> 422 before transfer
    const missingSync = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        folderId: explicitNoAiFolderId,
        relativePath: 'report-sync.txt',
        expectedSha256: sha256Hex(Buffer.from('hello')),
        totalSizeBytes: 5,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(missingSync.status).toBe(422);

    // Both BFF upload-init (L3513) and Sync init (L5290) MUST each record upload.classification_rejected
    const initRejectAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'target_id'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload.classification_rejected')
        .where('target_id', '=', explicitNoAiFolderId)
        .execute()
    );
    expect(initRejectAudits).toHaveLength(2);
    expect(initRejectAudits.every((r) => r.status === 'blocked')).toBe(true);

    const sessions = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('sync_upload_sessions')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('folder_id', '=', explicitNoAiFolderId)
        .execute()
    );
    expect(sessions).toHaveLength(0);

    // With explicit classification -> succeeds, 0 jobs, 0 model calls
    const okBff = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: explicitNoAiFolderId,
        fileName: 'approved-report.txt',
        mimeType: 'text/plain',
        sizeBytes: 12,
        classification: 'internal',
      },
      Buffer.from('approved-doc')
    );
    expect(okBff.initRes.status).toBe(200);
    expect(okBff.completeRes?.status).toBe(201);
    const completeJson = (await okBff.completeRes!.json()) as {
      classificationStatus: string;
      classificationJobId: string | null;
      file: { id: string; classification: string };
    };
    expect(completeJson.file.classification).toBe('internal');
    expect(completeJson.classificationStatus).toBe('classified');
    expect(completeJson.classificationJobId).toBeNull();
    expect(calledRoutes).toHaveLength(0);
  });

  it('Scenario 2 & 3: inherit_or_explicit, floor elevation across BFF & sync, and no downgrade on new_version', async () => {
    calledRoutes.length = 0;

    for (const [folderId, fallback] of [
      [inheritConfNoAiFolderId, 'reject'],
      [inheritRejectNoAiFolderId, 'reject'],
      [inheritManualNoAiFolderId, 'manual_review'],
    ] as const) {
      const r = await app.request(`/v1/oltp/governance/folder-ai-policies/${folderId}`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 0,
          classificationRequirement: 'inherit_or_explicit',
          unsetFallbackAction: fallback,
          aiMode: 'disabled',
          autoEnqueueOnUpload: false,
        }),
      });
      expect(r.status).toBe(200);
    }

    // Unset under confidential folder inherits 'confidential' and elevates requested 'public'
    const elevated = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: inheritConfNoAiFolderId,
        fileName: 'board.txt',
        mimeType: 'text/plain',
        sizeBytes: 5,
        classification: 'public',
      },
      Buffer.from('board')
    );
    expect(elevated.completeRes?.status).toBe(201);
    const elJson = (await elevated.completeRes!.json()) as {
      file: { id: string; classification: string };
      classificationDecision: {
        requestedClassification: string;
        effectiveClassification: string;
        adjusted: boolean;
        reason: string;
      };
    };
    expect(elJson.file.classification).toBe('confidential');
    expect(elJson.classificationDecision.requestedClassification).toBe('public');
    expect(elJson.classificationDecision.effectiveClassification).toBe('confidential');
    expect(elJson.classificationDecision.adjusted).toBe(true);
    expect(elJson.classificationDecision.reason).toBe('elevated_by_ancestor_floor');

    // Sync upload requesting 'public' into confidential folder also elevates to 'confidential'
    const syncBytes = Buffer.from('sync-board');
    const syncInit = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        folderId: inheritConfNoAiFolderId,
        relativePath: 'sync-board.txt',
        expectedSha256: sha256Hex(syncBytes),
        classification: 'public',
        totalSizeBytes: syncBytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(syncInit.status).toBe(201);
    const syncInitJson = (await syncInit.json()) as { sessionId: string };
    const putChunk = await app.request(
      `/v1/oltp/sync/uploads/${syncInitJson.sessionId}/chunks/0`,
      {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
          'x-chunk-sha256': sha256Hex(syncBytes),
          'content-type': 'application/octet-stream',
        },
        body: syncBytes,
      }
    );
    expect(putChunk.status).toBe(200);
    const syncCommit = await app.request(
      `/v1/oltp/sync/uploads/${syncInitJson.sessionId}/commit`,
      {
        method: 'POST',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
        },
      }
    );
    expect(syncCommit.status).toBe(200);
    expect(((await syncCommit.json()) as { classification: string }).classification).toBe(
      'confidential'
    );

    // New version trying to downgrade classification fails 400
    const downgrade = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: inheritConfNoAiFolderId,
        fileName: 'board.txt',
        targetFileId: elJson.file.id,
        conflictPolicy: 'new_version',
        mimeType: 'text/plain',
        sizeBytes: 6,
        classification: 'internal',
      },
      Buffer.from('board2')
    );
    expect(downgrade.initRes.status).toBe(400);

    // Unset under inherit+reject -> 422; under inherit+manual_review -> saved as unset with manual_review_required
    const rejRes = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: inheritRejectNoAiFolderId,
        fileName: 'no-label.txt',
        mimeType: 'text/plain',
        sizeBytes: 3,
      },
      Buffer.from('abc')
    );
    expect(rejRes.initRes.status).toBe(422);

    const manRes = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: inheritManualNoAiFolderId,
        fileName: 'manual-label.txt',
        mimeType: 'text/plain',
        sizeBytes: 3,
      },
      Buffer.from('abc')
    );
    expect(manRes.completeRes?.status).toBe(201);
    const manJson = (await manRes.completeRes!.json()) as {
      classificationStatus: string;
      classificationJobId: string | null;
      file: { classification: string };
    };
    expect(manJson.file.classification).toBe('unset');
    expect(manJson.classificationStatus).toBe('manual_review_required');
    expect(manJson.classificationJobId).toBeNull();
    expect(calledRoutes).toHaveLength(0);
  });

  it('Scenario 4: revoking AI policy while job is queued cancels execution with zero outbound calls and records clean audit metadata', async () => {
    calledRoutes.length = 0;

    await app.request(`/v1/oltp/governance/folder-ai-policies/${aiScopedFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: 0,
        classificationRequirement: 'optional',
        unsetFallbackAction: 'manual_review',
        aiMode: 'metadata_only',
        allowedRouteIds: ['ext-approved'],
        autoEnqueueOnUpload: true,
      }),
    });

    const upload = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: aiScopedFolderId,
        fileName: 'pending-cancel.txt',
        mimeType: 'text/plain',
        sizeBytes: 11,
      },
      Buffer.from('secret-body')
    );
    expect(upload.completeRes?.status).toBe(201);
    const upJson = (await upload.completeRes!.json()) as {
      file: { id: string };
      classificationStatus: string;
      classificationJobId: string | null;
    };
    expect(upJson.classificationStatus).toBe('queued_for_ai');
    expect(upJson.classificationJobId).toBeTruthy();

    const queuedAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'ai.classification_job_queued')
        .where('target_id', '=', upJson.file.id)
        .where(sql`metadata_json->>'jobId'`, '=', upJson.classificationJobId!)
        .execute()
    );
    expect(queuedAudit).toHaveLength(1);
    expect(queuedAudit[0]?.status).toBe('allowed');

    // Admin revokes AI permission BEFORE queued job executes
    const revokeRes = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${aiScopedFolderId}`,
      {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 1,
          aiMode: 'disabled',
        }),
      }
    );
    expect(revokeRes.status).toBe(200);

    const jobRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: upJson.classificationJobId! }
    );
    expect(jobRes.status).toBe('cancelled_revoked');
    expect(jobRes.decisionReason).toBe('ai_mode_disabled_while_queued');
    expect(jobRes.routeId).toBeNull();
    expect(calledRoutes).toHaveLength(0);

    // Separate classification status query works via API token (files:metadata:read)
    const statusRes = await app.request(
      `/v1/oltp/files/${upJson.file.id}/classification-status`,
      {
        headers: {
          authorization: `Bearer ${memberReadToken}`,
        },
      }
    );
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as {
      latestJob: Record<string, unknown>;
    };
    expect(statusJson.latestJob.status).toBe('cancelled_revoked');
    expect(statusJson.latestJob.routeId).toBeNull();
    expect(statusJson.latestJob.versionId).toBeTruthy();
    expect(statusJson.latestJob.allowedRouteIds).toBeUndefined();
    expect(statusJson.latestJob.effectiveAiMode).toBeUndefined();
    expect(statusJson.latestJob.operationId).toBeUndefined();
    expect(statusJson.latestJob.folderId).toBeUndefined();

    // Admin still receives the full job snapshot
    const adminStatusRes = await app.request(
      `/v1/oltp/files/${upJson.file.id}/classification-status`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
        },
      }
    );
    expect(adminStatusRes.status).toBe(200);
    const adminStatusJson = (await adminStatusRes.json()) as {
      latestJob: Record<string, unknown>;
    };
    expect(adminStatusJson.latestJob.effectiveAiMode).toBe('metadata_only');
    expect(adminStatusJson.latestJob.allowedRouteIds).toEqual(['ext-approved']);

    // Audit metadata never leaks raw file body or endpoint URLs
    const audits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', upJson.file.id)
        .execute()
    );
    const serialized = JSON.stringify(audits);
    expect(serialized).toContain('ai.classification_job_cancelled');
    expect(serialized).not.toContain('secret-body');
    expect(serialized).not.toContain('llm-approved.example.com');
  });

  it('Scenario 5: approved route timeout makes 0 calls to unpermitted routes and idempotent retry creates no duplicate versions', async () => {
    calledRoutes.length = 0;
    failApprovedWithTimeout = true;

    await app.request(`/v1/oltp/governance/folder-ai-policies/${aiTimeoutFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: 0,
        classificationRequirement: 'optional',
        unsetFallbackAction: 'manual_review',
        aiMode: 'metadata_only',
        allowedRouteIds: ['ext-approved'],
        autoEnqueueOnUpload: true,
      }),
    });

    const opId = crypto.randomUUID();
    const bytes = Buffer.from('timeout-test');
    const up = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: aiTimeoutFolderId,
        fileName: 'timeout.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        operationId: opId,
        expectedSha256: sha256Hex(bytes),
      },
      bytes
    );
    expect(up.completeRes?.status).toBe(201);
    const upJson = (await up.completeRes!.json()) as {
      file: { id: string; version: string };
      classificationJobId: string;
    };

    // Idempotent upload-complete retry creates no duplicate version or job
    const retryRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: {
        cookie: memberSessionCookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify({ operationId: opId }),
    });
    expect(retryRes.status).toBe(200);
    const versions = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('file_objects')
        .select('version_id')
        .where('tenant_id', '=', tenantA)
        .where('file_id', '=', upJson.file.id)
        .execute()
    );
    expect(versions).toHaveLength(1);

    const jobRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: upJson.classificationJobId }
    );
    expect(jobRes.status).toBe('failed');
    expect(calledRoutes).toEqual([`${ROUTE_EXT_APPROVED.baseUrl}/chat/completions`]);
    failApprovedWithTimeout = false;

    const failAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', upJson.file.id)
        .where('action', '=', 'ai.classification_job_failed')
        .execute()
    );
    expect(failAudits).toHaveLength(1);
    expect(failAudits[0]?.status).toBe('failed');
  });

  it('Scenario 6 & 7: manual classification wins over stale job, admin views/cancel work, member/token denied, legacy folders untouched, FORCE RLS isolated', async () => {
    calledRoutes.length = 0;

    await app.request(`/v1/oltp/governance/folder-ai-policies/${aiRaceFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: 0,
        classificationRequirement: 'optional',
        unsetFallbackAction: 'manual_review',
        aiMode: 'metadata_only',
        allowedRouteIds: ['local-ollama'],
        autoEnqueueOnUpload: true,
      }),
    });

    const up = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: aiRaceFolderId,
        fileName: 'race.txt',
        mimeType: 'text/plain',
        sizeBytes: 4,
      },
      Buffer.from('race')
    );
    const upJson = (await up.completeRes!.json()) as {
      file: { id: string };
      classificationJobId: string;
    };

    // Human classifies file BEFORE queued job executes
    const manualRes = await app.request(`/v1/oltp/files/${upJson.file.id}/classification`, {
      method: 'PATCH',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ classification: 'confidential', expectedVersion: '1' }),
    });
    expect(manualRes.status).toBe(200);

    const raceJobRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: upJson.classificationJobId }
    );
    expect(raceJobRes.status).toBe('stale_discarded');
    expect(calledRoutes).toHaveLength(0);

    // Non-admin and API token cannot manage folder AI policies
    const memberPut = await app.request(`${API_ORIGIN}/api/admin/folder-ai-policies/${plainFolderId}`, {
      method: 'PUT',
      headers: {
        cookie: memberSessionCookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify({ aiMode: 'disabled' }),
    });
    expect(memberPut.status).toBe(403);

    const tokenPut = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${plainFolderId}`,
      {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${memberReadToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ aiMode: 'disabled' }),
      }
    );
    expect(tokenPut.status).toBe(403);

    // Unknown route ID rejected
    const unknownRoute = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${plainFolderId}`,
      {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 0, allowedRouteIds: ['https://evil.example.com'] }),
      }
    );
    expect(unknownRoute.status).toBe(400);

    // Admin policy view reports impact counts & registered route IDs without secrets/URLs
    const viewRes = await app.request(
      `${API_ORIGIN}/api/admin/folder-ai-policies/${aiRaceFolderId}`,
      {
        headers: { cookie: adminSessionCookie },
      }
    );
    expect(viewRes.status).toBe(200);
    const viewText = await viewRes.text();
    expect(viewText).toContain('affectedFileCount');
    expect(viewText).toContain('queuedJobCount');
    expect(viewText).not.toContain('127.0.0.1:11434');

    // Legacy unconfigured folder still accepts unset uploads with zero AI enqueue
    const legacyUp = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: plainFolderId,
        fileName: 'legacy.txt',
        mimeType: 'text/plain',
        sizeBytes: 6,
      },
      Buffer.from('legacy')
    );
    expect(legacyUp.completeRes?.status).toBe(201);
    expect(((await legacyUp.completeRes!.json()) as { classificationJobId: null }).classificationJobId).toBeNull();

    // FORCE RLS: tenant B sees zero policies/jobs from tenant A
    const tenantBPolicies = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('folder_ai_policies').select('folder_id').execute()
    );
    const tenantBJobs = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('ai_classification_jobs').select('id').execute()
    );
    expect(tenantBPolicies).toEqual([]);
    expect(tenantBJobs).toEqual([]);
  });

  it('Scenario 8 (Plan A Review Regressions): C-1 v>=2 GET, list/delete, null reject, 404 cancel, C-2 mid-flight floor/egress revoke, C-3 lease reclaim & max_attempts, H-3 guest/token/oracle, H-4 floor persist on new_version, H-5 replay/cleanup, H-6 excerpt tightening, H-8 ON CONFLICT', async () => {
    const { classifyFileWithAiGuard } = await import(
      '../../src/repositories/ai-governance-repository.js'
    );
    const { AiConcurrencyLimitError } = await import(
      '../../src/domain/ai-egress-guard.js'
    );

    // Create dedicated test folders & guest user
    const guestId = 'u-fai-guest-a';
    const otherMemberId = 'u-fai-other-member-a';
    let regFolderId = '';
    let floorParentId = '';
    let floorChildId = '';
    let confFileForGuestId = '';
    let legacyUnsetFileId = '';
    let excerptFileId = '';
    let conflictFileId = '';

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          {
            id: guestId,
            tenant_id: tenantA,
            email: 'guest@fai.test',
            display_name: 'Guest A',
            role: 'member',
            user_type: 'guest',
          },
          {
            id: otherMemberId,
            tenant_id: tenantA,
            email: 'other@fai.test',
            display_name: 'Other A',
            role: 'member',
            user_type: 'member',
          },
        ])
        .execute();

      regFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: 'RegV2Folder',
          classification: 'unset',
        })
      ).folderId;

      floorParentId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: 'FloorParent',
          classification: 'unset',
        })
      ).folderId;
      floorChildId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: floorParentId,
          name: 'FloorChild',
          classification: 'unset',
        })
      ).folderId;

      for (const fid of [regFolderId, floorParentId, floorChildId]) {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: fid,
            grantee_type: 'user',
            grantee_id: memberA,
            role: 'editor',
            granted_by: adminA,
          })
          .execute();
      }

      // Grant guest viewer on board confidential folder to verify H-3 guest isolation
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: inheritConfNoAiFolderId,
          grantee_type: 'user',
          grantee_id: guestId,
          role: 'viewer',
          granted_by: adminA,
        })
        .execute();

      confFileForGuestId = crypto.randomUUID();
      legacyUnsetFileId = crypto.randomUUID();
      excerptFileId = crypto.randomUUID();
      conflictFileId = crypto.randomUUID();

      await tx
        .insertInto('files')
        .values([
          {
            id: confFileForGuestId,
            tenant_id: tenantA,
            folder_id: inheritConfNoAiFolderId,
            name: 'guest-blocked.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '4',
            upload_state: 'active',
            classification: 'confidential',
            current_version_id: crypto.randomUUID(),
            version: '1',
            created_by: adminA,
            updated_by: adminA,
            deleted_at: null,
          },
          {
            id: legacyUnsetFileId,
            tenant_id: tenantA,
            folder_id: floorChildId,
            name: 'legacy-unset.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '4',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: crypto.randomUUID(),
            version: '1',
            created_by: adminA,
            updated_by: adminA,
            deleted_at: null,
          },
          {
            id: excerptFileId,
            tenant_id: tenantA,
            folder_id: regFolderId,
            name: 'excerpt-tighten.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: crypto.randomUUID(),
            version: '1',
            created_by: adminA,
            updated_by: adminA,
            deleted_at: null,
          },
          {
            id: conflictFileId,
            tenant_id: tenantA,
            folder_id: regFolderId,
            name: 'conflict-sug.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '10',
            upload_state: 'active',
            classification: 'unset',
            current_version_id: crypto.randomUUID(),
            version: '1',
            created_by: adminA,
            updated_by: adminA,
            deleted_at: null,
          },
        ])
        .execute();
    });

    // --- C-1: PUT twice (policy_version = 2) -> GET single & GET list must return 200 (no BINDING_MISMATCH) ---
    const p1 = await app.request(`/v1/oltp/governance/folder-ai-policies/${regFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 0, aiMode: 'content_excerpt', autoEnqueueOnUpload: true }),
    });
    expect(p1.status).toBe(200);
    const p2 = await app.request(`/v1/oltp/governance/folder-ai-policies/${regFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 1, aiMode: 'content_excerpt', autoEnqueueOnUpload: true }),
    });
    expect(p2.status).toBe(200);
    expect(((await p2.json()) as { ownPolicy: { policyVersion: string } }).ownPolicy.policyVersion).toBe('2');

    const getV2 = await app.request(`/v1/oltp/governance/folder-ai-policies/${regFolderId}`, {
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
    });
    expect(getV2.status).toBe(200);
    expect(((await getV2.json()) as { ownPolicy: { policyVersion: string } }).ownPolicy.policyVersion).toBe('2');

    const listRes = await app.request('/v1/oltp/governance/folder-ai-policies', {
      headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
    });
    expect(listRes.status).toBe(200);

    // M-5: explicit null rejected 400; non-existent folder cancel-queued-jobs returns 404
    const nullReject = await app.request(`/v1/oltp/governance/folder-ai-policies/${regFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ expectedVersion: 2, aiMode: null }),
    });
    expect(nullReject.status).toBe(400);

    const cancelMissing = await app.request(
      '/v1/oltp/governance/folder-ai-policies/no-such-folder/cancel-queued-jobs',
      {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
      }
    );
    expect(cancelMissing.status).toBe(404);

    // H-3: guest denied on confidential file status; other member gets 404 (no oracle); member gets summary only
    const guestStatus = await app.request(
      `/v1/oltp/files/${confFileForGuestId}/classification-status`,
      {
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': guestId },
      }
    );
    expect(guestStatus.status).toBe(403);

    const oracleStatus = await app.request(
      `/v1/oltp/files/${confFileForGuestId}/classification-status`,
      {
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': otherMemberId },
      }
    );
    expect(oracleStatus.status).toBe(404);

    const memberStatus = await app.request(
      `/v1/oltp/files/${legacyUnsetFileId}/classification-status`,
      {
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': memberA },
      }
    );
    expect(memberStatus.status).toBe(200);
    const memberStatusJson = (await memberStatus.json()) as { effectivePolicy: Record<string, unknown> };
    expect(memberStatusJson.effectivePolicy.effectiveAllowedRouteIds).toBeUndefined();
    expect(memberStatusJson.effectivePolicy.folderPath).toBeUndefined();

    // H-4: existing unset file updated with new_version under elevated ancestor persists classification in DB
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('folders')
        .set({ classification: 'internal' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', floorParentId)
        .execute();
    });
    const legacyBaseVer = (await (
      await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(legacyUnsetFileId)}/versions`, {
        headers: { cookie: memberSessionCookie },
      })
    ).json()) as { currentVersionId: string };
    const newVerRes = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: floorChildId,
        fileName: 'legacy-unset.txt',
        targetFileId: legacyUnsetFileId,
        conflictPolicy: 'new_version',
        expectedBaseVersionId: legacyBaseVer.currentVersionId,
        mimeType: 'text/plain',
        sizeBytes: 4,
      },
      Buffer.from('v2!!')
    );
    expect(newVerRes.completeRes?.status).toBe(201);
    const persistedFloorFile = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('files')
        .select('classification')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', legacyUnsetFileId)
        .executeTakeFirstOrThrow()
    );
    expect(persistedFloorFile.classification).toBe('internal');

    // H-5: upload-init -> tighten policy -> upload-init replay returns 422 and fails op + aborts session
    const driftFolderId = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      const f = await createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA,
        actorEmail: 'admin@fai.test',
        parentId: null,
        name: 'DriftPolicy',
        classification: 'unset',
      });
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: f.folderId,
          grantee_type: 'user',
          grantee_id: memberA,
          role: 'editor',
          granted_by: adminA,
        })
        .execute();
      return f.folderId;
    });
    const driftOpId = crypto.randomUUID();
    const driftInit1 = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: {
        cookie: memberSessionCookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        folderId: driftFolderId,
        fileName: 'drift.txt',
        mimeType: 'text/plain',
        sizeBytes: 4,
        operationId: driftOpId,
      }),
    });
    expect(driftInit1.status).toBe(200);
    await app.request(`/v1/oltp/governance/folder-ai-policies/${driftFolderId}`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': adminA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: 0,
        classificationRequirement: 'explicit_required',
        unsetFallbackAction: 'reject',
        aiMode: 'disabled',
        autoEnqueueOnUpload: false,
      }),
    });
    const driftReplay = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: {
        cookie: memberSessionCookie,
        'content-type': 'application/json',
        origin: APP_ORIGIN,
      },
      body: JSON.stringify({
        folderId: driftFolderId,
        fileName: 'drift.txt',
        mimeType: 'text/plain',
        sizeBytes: 4,
        operationId: driftOpId,
      }),
    });
    expect(driftReplay.status).toBe(422);
    const driftOpRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('upload_operations')
        .select(['status', 'failure_code'])
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', driftOpId)
        .executeTakeFirstOrThrow()
    );
    expect(driftOpRow).toEqual({ status: 'failed', failure_code: 'CLASSIFICATION_REQUIRED' });

    // Tightened policy replay (web-bff-routes.ts L3189) records upload.classification_rejected
    const driftRejectAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'target_id'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload.classification_rejected')
        .where('target_id', '=', driftFolderId)
        .execute()
    );
    expect(driftRejectAudits).toHaveLength(1);
    expect(driftRejectAudits[0]?.status).toBe('blocked');

    // H-6: sync classifyFileWithAiGuard discards excerpt result when folder tightens content_excerpt -> metadata_only
    await expect(
      classifyFileWithAiGuard(
        dbHandle.db,
        {
          id: adminA,
          tenantId: tenantA,
          email: 'admin@fai.test',
          role: 'sys_admin',
          userType: 'member',
          status: 'active',
        },
        {
          fileId: excerptFileId,
          operationId: `sync-excerpt-tighten-${crypto.randomUUID()}`,
          excerpt: 'sensitive plain text excerpt',
          excerptSource: 'caller_supplied',
        },
        {
          aiRuntime,
          onBeforeFinalCommit: async () => {
            await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
              await tx
                .updateTable('folder_ai_policies')
                .set({ ai_mode: 'metadata_only' })
                .where('tenant_id', '=', tenantA)
                .where('folder_id', '=', regFolderId)
                .execute();
            });
          },
        }
      )
    ).rejects.toMatchObject({ code: 'STALE_CONTEXT', status: 409 });

    // C-2: async Phase 3 recomputes dataScopeNow and discards external result if ancestor escalates confidential mid-flight
    let extFolderId = '';
    let extFileId = '';
    let extJobId = '';
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      extFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: 'ExtRevokeMidFlight',
          classification: 'unset',
        })
      ).folderId;
      await tx
        .insertInto('folder_ai_policies')
        .values({
          tenant_id: tenantA,
          folder_id: extFolderId,
          policy_version: '1',
          classification_requirement: 'optional',
          unset_fallback_action: 'manual_review',
          ai_mode: 'metadata_only',
          allowed_route_ids: ['ext-approved'],
          auto_enqueue_on_upload: true,
          updated_by: adminA,
        })
        .execute();
      extFileId = crypto.randomUUID();
      const extVerId = crypto.randomUUID();
      await tx
        .insertInto('files')
        .values({
          id: extFileId,
          tenant_id: tenantA,
          folder_id: extFolderId,
          name: 'midflight.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '4',
          upload_state: 'active',
          classification: 'unset',
          current_version_id: extVerId,
          version: '1',
          created_by: adminA,
          updated_by: adminA,
          deleted_at: null,
        })
        .execute();
      extJobId = crypto.randomUUID();
      await tx
        .insertInto('ai_classification_jobs')
        .values({
          id: extJobId,
          tenant_id: tenantA,
          file_id: extFileId,
          file_version: '1',
          version_id: extVerId,
          folder_id: extFolderId,
          operation_id: `ai-job-${extFileId}-v1`,
          policy_version: '1',
          policy_fingerprint: 'fp',
          effective_ai_mode: 'metadata_only',
          allowed_route_ids: ['ext-approved'],
          status: 'queued',
          decision_reason: 'unset_queued_for_ai',
          attempts: 0,
          max_attempts: 3,
          requested_by: adminA,
        })
        .execute();
    });

    const midRes = await processAiClassificationJob(
      dbHandle.db,
      {
        aiRuntime,
        onBeforeFinalCommit: async () => {
          await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
            await tx
              .updateTable('folders')
              .set({ classification: 'confidential' })
              .where('tenant_id', '=', tenantA)
              .where('id', '=', extFolderId)
              .execute();
          });
        },
      },
      { tenantId: tenantA, jobId: extJobId }
    );
    expect(midRes.status).toBe('stale_discarded');
    expect(midRes.decisionReason).toBe('ancestor_floor_escalated_during_inference');

    const midAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'ai.suggestion_discarded_stale')
        .where(sql<boolean>`metadata_json->>'jobId' = ${extJobId}`)
        .execute()
    );
    expect(midAudit).toHaveLength(1);
    expect(midAudit[0]?.status).toBe('blocked');

    // C-3 & H-1: expired running lease is reclaimed; max_attempts terminates; M-7 concurrency deletes ledger row
    const leaseJobId = crypto.randomUUID();
    const leaseFileId = crypto.randomUUID();
    const leaseVerId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: leaseFileId,
          tenant_id: tenantA,
          folder_id: regFolderId,
          name: 'lease.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '4',
          upload_state: 'active',
          classification: 'unset',
          current_version_id: leaseVerId,
          version: '1',
          created_by: adminA,
          updated_by: adminA,
          deleted_at: null,
        })
        .execute();
      await tx
        .insertInto('ai_classification_jobs')
        .values({
          id: leaseJobId,
          tenant_id: tenantA,
          file_id: leaseFileId,
          file_version: '1',
          version_id: leaseVerId,
          folder_id: regFolderId,
          operation_id: `ai-job-${leaseFileId}-v1`,
          policy_version: '1',
          policy_fingerprint: 'fp',
          effective_ai_mode: 'metadata_only',
          allowed_route_ids: ['local-ollama'],
          status: 'running',
          decision_reason: 'unset_queued_for_ai',
          attempts: 2,
          max_attempts: 3,
          lease_token: 'expired-tok',
          lease_expires_at: new Date(Date.now() - 60_000),
          requested_by: adminA,
        })
        .execute();
    });

    const concRuntime = {
      ...aiRuntime,
      async classify() {
        throw new AiConcurrencyLimitError();
      },
    };
    const concRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime: concRuntime },
      { tenantId: tenantA, jobId: leaseJobId }
    );
    // Attempt 3 == max_attempts -> terminal failed, zero budget row retained
    expect(concRes.status).toBe('failed');
    expect(concRes.retryable).toBe(false);
    const concLedger = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_usage_ledger')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('operation_id', '=', `ai-job-${leaseFileId}-v1`)
        .execute()
    );
    expect(concLedger).toHaveLength(0);

    // H-8: ON CONFLICT on ai_classification_suggestions never writes dangling suggestion_id
    const conflictJobId = crypto.randomUUID();
    const conflictOpId = `ai-job-${conflictFileId}-v1`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('ai_classification_suggestions')
        .values({
          id: 'existing-sug-id',
          tenant_id: tenantA,
          operation_id: conflictOpId,
          file_id: conflictFileId,
          file_version: '1',
          suggested_label: 'internal',
          confidence: 0.9,
          reason: 'pre-existing',
          data_scope: 'confidential_local_only',
          destination_zone: 'local_closed',
          route_id: 'local-ollama',
          model_name: 'qwen2.5:14b-instruct',
          status: 'pending_review',
          requested_by: adminA,
        })
        .execute();
      await tx
        .insertInto('ai_classification_jobs')
        .values({
          id: conflictJobId,
          tenant_id: tenantA,
          file_id: conflictFileId,
          file_version: '1',
          version_id: (
            await tx
              .selectFrom('files')
              .select('current_version_id')
              .where('tenant_id', '=', tenantA)
              .where('id', '=', conflictFileId)
              .executeTakeFirstOrThrow()
          ).current_version_id!,
          folder_id: regFolderId,
          operation_id: conflictOpId,
          policy_version: '1',
          policy_fingerprint: 'fp',
          effective_ai_mode: 'metadata_only',
          allowed_route_ids: ['local-ollama'],
          status: 'queued',
          decision_reason: 'unset_queued_for_ai',
          attempts: 0,
          max_attempts: 3,
          requested_by: adminA,
        })
        .execute();
    });
    const conflictRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: conflictJobId }
    );
    expect(conflictRes.status).toBe('stale_discarded');
    expect(conflictRes.decisionReason).toBe('suggestion_operation_conflict');
    const conflictAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'ai.suggestion_discarded_stale')
        .where(sql<boolean>`metadata_json->>'jobId' = ${conflictJobId}`)
        .execute()
    );
    expect(conflictAudit).toHaveLength(1);
    expect(conflictAudit[0]?.status).toBe('blocked');
    const conflictJobRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_classification_jobs')
        .select('suggestion_id')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', conflictJobId)
        .executeTakeFirstOrThrow()
    );
    expect(conflictJobRow.suggestion_id).toBe('existing-sug-id');

    // Trigger folder_ai.jobs_cancelled on an existing folder with a queued job before deleting its policy
    const cancelJobId = `job-cancel-${crypto.randomUUID()}`;
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('ai_classification_jobs')
        .values({
          id: cancelJobId,
          tenant_id: tenantA,
          file_id: conflictFileId,
          file_version: '99',
          version_id: `ver-cancel-${crypto.randomUUID()}`,
          folder_id: regFolderId,
          operation_id: `op-cancel-${crypto.randomUUID()}`,
          policy_fingerprint: 'fp-cancel-test',
          effective_ai_mode: 'metadata_only',
          decision_reason: 'test_cancel',
          requested_by: adminA,
          status: 'queued',
        })
        .execute()
    );
    const cancelExistingRes = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${regFolderId}/cancel-queued-jobs`,
      {
        method: 'POST',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
      }
    );
    expect(cancelExistingRes.status).toBe(200);
    expect(((await cancelExistingRes.json()) as { cancelledCount: number }).cancelledCount).toBe(1);

    // DELETE policy works with AccessKit validateWrite
    const delRes = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${regFolderId}?expectedVersion=2`,
      {
        method: 'DELETE',
        headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': adminA },
      }
    );
    expect(delRes.status).toBe(200);

    // Assert folder AI policy & async job audit_logs rows persisted
    const faiAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .execute()
    );
    const faiActions = new Set(faiAudits.map((r) => r.action));
    for (const expectedAction of [
      'folder_ai.policy_upserted',
      'folder_ai.policy_deleted',
      'folder_ai.jobs_cancelled',
      'ai.suggestion_discarded_stale',
      'upload.classification_rejected',
    ]) {
      expect(faiActions.has(expectedAction), `missing audit_logs action ${expectedAction}`).toBe(true);
    }
  });

  it('Scenario 9 (Codex PR #56 Regressions): root-level sync update inherits classification, trashed ancestor terminates job, non-admin job response omits policy fields', async () => {
    let rootFolderId = '';
    let rootFileId = '';
    let trashParentId = '';
    let trashChildId = '';
    let trashFileId = '';
    let trashJobId = '';

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      rootFolderId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: 'CodexRootSync',
          classification: 'unset',
        })
      ).folderId;

      trashParentId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: 'CodexTrashParent',
          classification: 'unset',
        })
      ).folderId;

      trashChildId = (
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: trashParentId,
          name: 'CodexTrashChild',
          classification: 'unset',
        })
      ).folderId;

      for (const fid of [rootFolderId, trashParentId, trashChildId]) {
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: fid,
            grantee_type: 'user',
            grantee_id: memberA,
            role: 'editor',
            granted_by: adminA,
          })
          .execute();
      }

      rootFileId = crypto.randomUUID();
      const rootVerId = crypto.randomUUID();
      await tx
        .insertInto('files')
        .values({
          id: rootFileId,
          tenant_id: tenantA,
          folder_id: rootFolderId,
          name: 'existing-root.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '5',
          classification: 'internal',
          version: '1',
          current_version_id: rootVerId,
          upload_state: 'active',
          created_by: memberA,
          updated_by: memberA,
          deleted_at: null,
        })
        .execute();

      trashFileId = crypto.randomUUID();
      const trashVerId = crypto.randomUUID();
      trashJobId = crypto.randomUUID();
      await tx
        .insertInto('files')
        .values({
          id: trashFileId,
          tenant_id: tenantA,
          folder_id: trashChildId,
          name: 'pending-trash.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '5',
          classification: 'unset',
          version: '1',
          current_version_id: trashVerId,
          upload_state: 'active',
          created_by: memberA,
          updated_by: memberA,
          deleted_at: null,
        })
        .execute();
      await tx
        .insertInto('ai_classification_jobs')
        .values({
          id: trashJobId,
          tenant_id: tenantA,
          file_id: trashFileId,
          file_version: '1',
          version_id: trashVerId,
          folder_id: trashChildId,
          operation_id: `op-codex-trash-${crypto.randomUUID()}`,
          policy_version: '1',
          policy_fingerprint: 'fp',
          effective_ai_mode: 'metadata_only',
          allowed_route_ids: ['local-ollama'],
          status: 'queued',
          decision_reason: 'unset_queued_for_ai',
          attempts: 0,
          max_attempts: 3,
          requested_by: adminA,
        })
        .execute();
    });

    // 1. Set explicit_required on rootFolderId, then sync-init an update to existing root-level classified file without passing classification
    const putPolicyRes = await app.request(
      `/v1/oltp/governance/folder-ai-policies/${rootFolderId}`,
      {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 0,
          classificationRequirement: 'explicit_required',
          unsetFallbackAction: 'reject',
          aiMode: 'disabled',
          autoEnqueueOnUpload: false,
        }),
      }
    );
    expect(putPolicyRes.status).toBe(200);

    const payloadBytes = Buffer.from('hello');
    const syncInitRes = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        folderId: rootFolderId,
        relativePath: 'existing-root.txt',
        expectedFileId: rootFileId,
        expectedVersion: '1',
        expectedSha256: sha256Hex(payloadBytes),
        totalSizeBytes: payloadBytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(syncInitRes.status).toBe(201);

    // 2. Non-admin member cannot see allowedRouteIds/effectiveAiMode on a queued latestJob before inference runs
    const memberQueuedStatusRes = await app.request(
      `/v1/oltp/files/${trashFileId}/classification-status`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': memberA,
        },
      }
    );
    expect(memberQueuedStatusRes.status).toBe(200);
    const memberQueuedStatusJson = (await memberQueuedStatusRes.json()) as {
      latestJob: Record<string, unknown>;
    };
    expect(memberQueuedStatusJson.latestJob.status).toBe('queued');
    expect(memberQueuedStatusJson.latestJob.allowedRouteIds).toBeUndefined();
    expect(memberQueuedStatusJson.latestJob.effectiveAiMode).toBeUndefined();
    expect(memberQueuedStatusJson.latestJob.operationId).toBeUndefined();
    expect(memberQueuedStatusJson.latestJob.folderId).toBeUndefined();

    // 3. Soft-delete ancestor folder and verify worker marks job terminal stale_discarded (retryable: false)
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('folders')
        .set({ deleted_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', trashParentId)
        .execute();
    });
    const trashRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: trashJobId }
    );
    expect(trashRes.status).toBe('stale_discarded');
    expect(trashRes.decisionReason).toBe('folder_or_ancestor_deleted');
    expect(trashRes.retryable).toBe(false);

    const trashJobStatus = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('ai_classification_jobs')
        .select(['status', 'completed_at', 'attempts'])
        .where('tenant_id', '=', tenantA)
        .where('id', '=', trashJobId)
        .executeTakeFirstOrThrow()
    );
    expect(trashJobStatus.status).toBe('stale_discarded');
    expect(trashJobStatus.completed_at).not.toBeNull();
    expect(trashJobStatus.attempts).toBe(0);
  });

  it('Scenario 10 (Issue #51 / C-12d): covers all terminal/defer/lease-lost worker guards in processAiClassificationJob', async () => {
    const regFolder = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA,
        actorEmail: 'admin@fai.test',
        parentId: null,
        name: `Reg-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'unset',
      })
    );
    const regFolderId = regFolder.folderId;

    // 1. Missing job -> stale_discarded / job_not_found (line 1426)
    const missingRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: crypto.randomUUID() }
    );
    expect(missingRes.status).toBe('stale_discarded');
    expect(missingRes.decisionReason).toBe('job_not_found');

    const insertQueuedJob = async (opts: {
      folderId?: string | null;
      classification?: 'unset' | 'internal';
      attempts?: number;
      maxAttempts?: number;
      quarantined?: boolean;
      fileName?: string;
    }) => {
      const fId = crypto.randomUUID();
      const vId = crypto.randomUUID();
      const jId = crypto.randomUUID();
      const targetFolder = opts.folderId === undefined ? regFolderId : opts.folderId;
      const fileFolderId = targetFolder ?? regFolderId;
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: fId,
            tenant_id: tenantA,
            folder_id: fileFolderId,
            name: opts.fileName ?? `${fId}.txt`,
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '4',
            upload_state: 'active',
            classification: opts.classification ?? 'unset',
            current_version_id: vId,
            version: '1',
            created_by: adminA,
            updated_by: adminA,
            deleted_at: null,
          })
          .execute();
        if (opts.quarantined) {
          await tx
            .insertInto('file_tags')
            .values({
              tenant_id: tenantA,
              file_id: fId,
              tag: 'quarantined',
              applied_by: adminA,
            })
            .execute();
        }
        await tx
          .insertInto('ai_classification_jobs')
          .values({
            id: jId,
            tenant_id: tenantA,
            file_id: fId,
            file_version: '1',
            version_id: vId,
            folder_id: targetFolder,
            operation_id: `ai-job-${fId}-v1`,
            policy_version: '1',
            policy_fingerprint: 'fp',
            effective_ai_mode: 'metadata_only',
            allowed_route_ids: ['local-ollama'],
            status: 'queued',
            decision_reason: 'unset_queued_for_ai',
            attempts: opts.attempts ?? 0,
            max_attempts: opts.maxAttempts ?? 3,
            requested_by: adminA,
          })
          .execute();
      });
      return { fId, vId, jId };
    };

    // 2. attempts >= max_attempts (line 1525)
    const maxJob = await insertQueuedJob({ attempts: 3, maxAttempts: 3 });
    const maxRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: maxJob.jId });
    expect(maxRes.status).toBe('failed');
    expect(maxRes.decisionReason).toBe('max_attempts_exceeded');

    // 3. !job.folder_id (line 1535)
    const noFolderJob = await insertQueuedJob({ folderId: null });
    const noFolderRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: noFolderJob.jId });
    expect(noFolderRes.status).toBe('stale_discarded');
    expect(noFolderRes.decisionReason).toBe('origin_folder_deleted');

    // 4. quarantined file (line 1588)
    const qJob = await insertQueuedJob({ quarantined: true });
    const qRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: qJob.jId });
    expect(qRes.status).toBe('stale_discarded');
    expect(qRes.decisionReason).toBe('file_quarantined');

    // 5. already classified file (line 1597)
    const clsJob = await insertQueuedJob({ classification: 'internal' });
    const clsRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: clsJob.jId });
    expect(clsRes.status).toBe('skipped_classified');
    expect(clsRes.decisionReason).toBe('already_classified');

    // 5b. Re-invoking terminal job hits !claimable early return (line 1447) without recording a duplicate audit log
    const nonClaimableRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: clsJob.jId });
    expect(nonClaimableRes.status).toBe('skipped_classified');
    const clsAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', clsJob.fId)
        .where('action', '=', 'ai.classification_job_skipped')
        .execute()
    );
    expect(clsAudits).toHaveLength(1);

    // 6. ancestor classification floor present (line 1621)
    const floorFolder = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA,
        actorEmail: 'admin@fai.test',
        parentId: null,
        name: `Floor-${crypto.randomUUID().slice(0, 6)}`,
        classification: 'confidential',
      })
    );
    const floorFolderId = floorFolder.folderId;
    const floorJob = await insertQueuedJob({ folderId: floorFolderId });
    const floorRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: floorJob.jId });
    expect(floorRes.status).toBe('skipped_policy');
    expect(floorRes.decisionReason).toBe('ancestor_floor_present');

    // 7. !deps.aiRuntime (line 1638)
    const noRtJob = await insertQueuedJob({});
    const noRtRes = await processAiClassificationJob(dbHandle.db, {}, { tenantId: tenantA, jobId: noRtJob.jId });
    expect(noRtRes.status).toBe('deferred_policy_unavailable');
    expect(noRtRes.decisionReason).toBe('ai_runtime_unconfigured');

    // 8. plan.allowedRoutes.length === 0 (line 1664)
    const emptyRtJob = await insertQueuedJob({});
    const emptyRtRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime: createAiModelRuntime({ routes: [] }) },
      { tenantId: tenantA, jobId: emptyRtJob.jId }
    );
    expect(emptyRtRes.status).toBe('cancelled_revoked');
    expect(emptyRtRes.decisionReason).toBe('no_permitted_route');

    // 9. dailyRequestBudget exceeded (line 1686) — seed an explicit ledger row so test passes standalone
    const budgetJob = await insertQueuedJob({});
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('ai_usage_ledger')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          operation_id: `budget-seed-${budgetJob.jId}`,
          actor_id: adminA,
          file_id: budgetJob.fId,
          data_scope: 'confidential_local_only',
          destination_zone: 'local_closed',
          route_id: 'local-ollama',
          outcome: 'allowed',
        })
        .execute();
      await tx
        .updateTable('tenant_policies')
        .set({ ai_daily_request_budget: 1 })
        .where('tenant_id', '=', tenantA)
        .execute();
    });
    try {
      const budgetRes = await processAiClassificationJob(dbHandle.db, { aiRuntime }, { tenantId: tenantA, jobId: budgetJob.jId });
      expect(budgetRes.status).toBe('deferred_policy_unavailable');
      expect(budgetRes.decisionReason).toBe('daily_budget_exceeded');
    } finally {
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .updateTable('tenant_policies')
          .set({ ai_daily_request_budget: 100 })
          .where('tenant_id', '=', tenantA)
          .execute();
      });
    }

    // 10. Phase 3 lease_lost (line 1943)
    const leaseLostJob = await insertQueuedJob({});
    const leaseLostRes = await processAiClassificationJob(
      dbHandle.db,
      {
        aiRuntime,
        onBeforeFinalCommit: async () => {
          await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
            await tx
              .updateTable('ai_classification_jobs')
              .set({ lease_token: 'stolen-lease-token' })
              .where('tenant_id', '=', tenantA)
              .where('id', '=', leaseLostJob.jId)
              .execute();
          });
        },
      },
      { tenantId: tenantA, jobId: leaseLostJob.jId }
    );
    expect(leaseLostRes.status).toBe('stale_discarded');
    expect(leaseLostRes.decisionReason).toBe('lease_lost');

    // 11. Happy-path completion emits ai.classification_job_completed audit_logs row
    const okJob = await insertQueuedJob({});
    const okRes = await processAiClassificationJob(
      dbHandle.db,
      { aiRuntime },
      { tenantId: tenantA, jobId: okJob.jId }
    );
    expect(okRes.status).toBe('completed');
    const okAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('target_id', '=', okJob.fId)
        .where('action', '=', 'ai.classification_job_completed')
        .execute()
    );
    expect(okAudit).toHaveLength(1);
    expect(okAudit[0]?.status).toBe('allowed');
  });

  it('Scenario 11 (Issue #51 / C-12d): records upload.classification_rejected and upload_operation.failed across mid-upload tightening, token revocation, and sync commit conflict', async () => {
    const mkStrictFolder = async (label: string) => {
      const f = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const created = await createFolder(tx, {
          tenantId: tenantA,
          actorId: adminA,
          actorEmail: 'admin@fai.test',
          parentId: null,
          name: `${label}-${crypto.randomUUID().slice(0, 6)}`,
          classification: 'unset',
        });
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: created.folderId,
            grantee_type: 'user',
            grantee_id: memberA,
            role: 'editor',
            granted_by: adminA,
          })
          .execute();
        return created;
      });
      return f.folderId;
    };
    const tightenFolder = async (folderId: string) => {
      const res = await app.request(`/v1/oltp/governance/folder-ai-policies/${folderId}`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': adminA,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          expectedVersion: 0,
          classificationRequirement: 'explicit_required',
          unsetFallbackAction: 'reject',
          aiMode: 'disabled',
          allowedRouteIds: [],
          autoEnqueueOnUpload: false,
        }),
      });
      expect(res.status).toBe(200);
    };

    const bytes = Buffer.from('abcd');
    const sha = sha256Hex(bytes);

    // 1. Sync commit rejected after policy tightened (app.ts L5612)
    const syncCommitFolder = await mkStrictFolder('SyncCommitReject');
    const syncCommitInit = await app.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        folderId: syncCommitFolder,
        relativePath: 'commit-reject.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(syncCommitInit.status).toBe(201);
    const { sessionId: syncCommitSid } = (await syncCommitInit.json()) as { sessionId: string };
    const syncCommitPut = await app.request(`/v1/oltp/sync/uploads/${syncCommitSid}/chunks/0`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/octet-stream',
        'x-chunk-sha256': sha,
      },
      body: bytes,
    });
    expect(syncCommitPut.status).toBe(200);
    await tightenFolder(syncCommitFolder);
    const syncCommitRes = await app.request(`/v1/oltp/sync/uploads/${syncCommitSid}/commit`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: '{}',
    });
    expect(syncCommitRes.status).toBe(422);
    const syncCommitAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload.classification_rejected')
        .where('target_id', '=', syncCommitFolder)
        .execute()
    );
    expect(syncCommitAudit).toHaveLength(1);
    expect(syncCommitAudit[0]?.status).toBe('blocked');

    // 3. BFF upload-complete rejected after policy tightened (web-bff-routes.ts L4839 + L4897)
    const bffCompleteFolder = await mkStrictFolder('BffCompleteReject');
    const bffOpId = crypto.randomUUID();
    const bffInit = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { cookie: memberSessionCookie, 'content-type': 'application/json', origin: APP_ORIGIN },
      body: JSON.stringify({
        folderId: bffCompleteFolder,
        fileName: 'bff-complete-reject.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        expectedSha256: sha,
        operationId: bffOpId,
      }),
    });
    expect(bffInit.status).toBe(200);
    const { uploadUrl: bffPutUrl } = (await bffInit.json()) as { uploadUrl: string };
    expect(
      (
        await app.request(`${API_ORIGIN}${bffPutUrl}`, {
          method: 'PUT',
          headers: { cookie: memberSessionCookie, 'content-type': 'text/plain', origin: APP_ORIGIN },
          body: bytes,
        })
      ).status
    ).toBe(200);
    await tightenFolder(bffCompleteFolder);
    const bffCompRes = await app.request(`${API_ORIGIN}/api/files/upload-complete`, {
      method: 'POST',
      headers: { cookie: memberSessionCookie, 'content-type': 'application/json', origin: APP_ORIGIN },
      body: JSON.stringify({ operationId: bffOpId }),
    });
    expect(bffCompRes.status).toBe(422);
    const bffCompClsAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload.classification_rejected')
        .where('target_id', '=', bffCompleteFolder)
        .execute()
    );
    expect(bffCompClsAudit).toHaveLength(1);
    const bffCompOpAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload_operation.failed')
        .where('target_id', '=', bffOpId)
        .execute()
    );
    expect(bffCompOpAudit).toHaveLength(1);
    expect(bffCompOpAudit[0]?.status).toBe('blocked');

    // 4. BFF upload-put revoked scope / epoch stale fails linked op (web-bff-routes.ts L4280)
    const putFailFolder = await mkStrictFolder('BffPutFail');
    const tokCreated = await createApiToken(
      dbHandle.db,
      { id: memberA, tenantId: tenantA, email: 'member@fai.test', role: 'member', userType: 'member', status: 'active' },
      {
        name: 'PutFailToken',
        scopes: ['files:create'],
        folderIds: [putFailFolder],
        includeSubfolders: false,
        expiresInDays: 7,
      },
      {}
    );
    const putFailOpId = crypto.randomUUID();
    const putFailInit = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokCreated.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        folderId: putFailFolder,
        fileName: 'put-fail.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        expectedSha256: sha,
        operationId: putFailOpId,
      }),
    });
    expect(putFailInit.status).toBe(200);
    const { uploadUrl: putFailUrl } = (await putFailInit.json()) as { uploadUrl: string };
    // Bump tenant authz_epoch so PUT authenticates via middleware, then fails inside route with AUTHZ_EPOCH_STALE
    const prevEpochRow = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantA).executeTakeFirstOrThrow()
    );
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .updateTable('tenants')
        .set({ authz_epoch: String(BigInt(prevEpochRow.authz_epoch) + 1n) })
        .where('id', '=', tenantA)
        .execute();
    });
    const putFailRes = await app.request(`${API_ORIGIN}${putFailUrl}`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${tokCreated.token}`, 'content-type': 'text/plain' },
      body: bytes,
    });
    expect(putFailRes.status).toBe(409);
    const putFailAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload_operation.failed')
        .where('target_id', '=', putFailOpId)
        .execute()
    );
    expect(putFailAudit).toHaveLength(1);
    expect(putFailAudit[0]?.status).toBe('blocked');

    // 5. Sync commit conflict with linked operationId (sync-repository.ts L1818)
    const conflictFolder = await mkStrictFolder('SyncLinkedConflict');
    const origBytes = Buffer.from('orig');
    const origUp = await bffUploadFlow(
      memberSessionCookie,
      {
        folderId: conflictFolder,
        fileName: 'linked-orig.txt',
        mimeType: 'text/plain',
        sizeBytes: origBytes.byteLength,
        expectedSha256: sha256Hex(origBytes),
      },
      origBytes
    );
    expect(origUp.completeRes?.status).toBe(201);
    const origFile = ((await origUp.completeRes!.json()) as { file: { id: string; version: string } }).file;
    const conflictOpId = crypto.randomUUID();
    const origBaseVer = (await (
      await app.request(`${API_ORIGIN}/api/files/${encodeURIComponent(origFile.id)}/versions`, {
        headers: { cookie: memberSessionCookie },
      })
    ).json()) as { currentVersionId: string };
    const conflictInit = await app.request(`${API_ORIGIN}/api/files/upload-init`, {
      method: 'POST',
      headers: { cookie: memberSessionCookie, 'content-type': 'application/json', origin: APP_ORIGIN },
      body: JSON.stringify({
        folderId: conflictFolder,
        targetFileId: origFile.id,
        fileName: 'linked-orig.txt',
        mimeType: 'text/plain',
        sizeBytes: bytes.byteLength,
        expectedSha256: sha,
        expectedBaseVersionId: origBaseVer.currentVersionId,
        conflictPolicy: 'new_version',
        operationId: conflictOpId,
      }),
    });
    expect(conflictInit.status).toBe(200);
    const conflictInitJson = (await conflictInit.json()) as { sessionId?: string; uploadUrl: string };
    const conflictSid =
      conflictInitJson.sessionId ??
      conflictInitJson.uploadUrl.split('/').pop()!.split('?')[0]!;
    expect(
      (
        await app.request(`${API_ORIGIN}${conflictInitJson.uploadUrl}`, {
          method: 'PUT',
          headers: { cookie: memberSessionCookie, 'content-type': 'text/plain', origin: APP_ORIGIN },
          body: bytes,
        })
      ).status
    ).toBe(200);
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ name: 'linked-renamed.txt' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', origFile.id)
        .execute()
    );
    const syncConflictRes = await app.request(`/v1/oltp/sync/uploads/${conflictSid}/commit`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': memberA,
        'content-type': 'application/json',
      },
      body: '{}',
    });
    expect(syncConflictRes.status).toBe(409);
    const syncConflictAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'upload_operation.failed')
        .where('target_id', '=', conflictOpId)
        .execute()
    );
    expect(syncConflictAudit).toHaveLength(1);
    expect(syncConflictAudit[0]?.status).toBe('blocked');
  });

  it('Issue #51 Batch B-1: rejects API token management, inactive user, non-admin, validateWrite failure, and stale/out-of-scope status tokens', async () => {
    const fRes = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA,
        actorEmail: 'admin@fai.test',
        parentId: null,
        name: `FaiB1-${crypto.randomUUID().slice(0, 6)}`,
      })
    );
    const otherF = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      createFolder(tx, {
        tenantId: tenantA,
        actorId: adminA,
        actorEmail: 'admin@fai.test',
        parentId: null,
        name: `FaiB1Other-${crypto.randomUUID().slice(0, 6)}`,
      })
    );
    const fId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('files')
        .values({
          id: fId,
          tenant_id: tenantA,
          folder_id: fRes.folderId,
          name: 'fai-b1.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: '10',
          classification: 'internal',
          upload_state: 'active',
          version: '1',
          created_by: adminA,
          updated_by: adminA,
        })
        .execute()
    );
    const adminUser = {
      id: adminA,
      tenantId: tenantA,
      email: 'admin@fai.test',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const memberUser = {
      id: memberA,
      tenantId: tenantA,
      email: 'member@fai.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const tok = await createApiToken(
      dbHandle.db,
      adminUser,
      {
        name: 'Fai B1 Token',
        scopes: ['files:metadata:read'],
        folderIds: [otherF.folderId],
        includeSubfolders: false,
        expiresInDays: 7,
      },
      {}
    );
    const staleTokAdmin = {
      ...adminUser,
      apiToken: {
        id: tok.apiToken.id,
        tokenPrefix: tok.token.slice(0, 12),
        scopes: ['files:metadata:read' as const],
        folderIds: [fRes.folderId],
        includeSubfolders: false,
        expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      },
    };
    const deps = { aiRuntime };

    // folder-ai-policy-repository.ts:162 — API token denied policy management
    await expect(
      getFolderAiPolicyView(dbHandle.db, staleTokAdmin, fRes.folderId, deps)
    ).rejects.toMatchObject({ status: 403, code: 'TOKEN_OPERATION_NOT_ALLOWED' });

    // folder-ai-policy-repository.ts:192 — suspended user denied
    const suspId = `u-fai-s-${crypto.randomUUID().slice(0, 6)}`;
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('users')
        .values({
          id: suspId,
          tenant_id: tenantA,
          email: `${suspId}@fai.test`,
          display_name: 'Susp Fai',
          role: 'sys_admin',
          user_type: 'member',
          status: 'suspended',
        })
        .execute()
    );
    await expect(
      getFolderAiPolicyView(
        dbHandle.db,
        { id: suspId, tenantId: tenantA, email: `${suspId}@fai.test`, role: 'sys_admin', userType: 'member', status: 'active' },
        fRes.folderId,
        deps
      )
    ).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });

    // folder-ai-policy-repository.ts:234 — non-admin denied upsertFolderAiPolicy BEFORE unknown-key 400 validation
    await expect(
      upsertFolderAiPolicy(dbHandle.db, memberUser, { folderId: fRes.folderId, rawBody: { bogusKey: 1 } }, deps)
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // folder-ai-policy-repository.ts:1001 — validateWrite reject on upsertFolderAiPolicy
    forceFolderAiValidateWriteReject = true;
    try {
      await expect(
        upsertFolderAiPolicy(dbHandle.db, adminUser, { folderId: fRes.folderId, rawBody: { aiMode: 'disabled' } }, deps)
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      expect(forceFolderAiValidateWriteReject).toBe(false);
    } finally {
      forceFolderAiValidateWriteReject = false;
    }

    // Seed a real policy so delete reaches validateWrite
    await upsertFolderAiPolicy(dbHandle.db, adminUser, { folderId: fRes.folderId, rawBody: { aiMode: 'disabled' } }, deps);

    // folder-ai-policy-repository.ts:1152 — validateWrite reject on deleteFolderAiPolicy
    forceFolderAiValidateWriteReject = true;
    try {
      await expect(
        deleteFolderAiPolicy(dbHandle.db, adminUser, { folderId: fRes.folderId }, deps)
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      expect(forceFolderAiValidateWriteReject).toBe(false);
    } finally {
      forceFolderAiValidateWriteReject = false;
    }

    // folder-ai-policy-repository.ts:2390 — nonexistent fileId with token caller -> 404 NOT_FOUND
    // (if L2390 is bypassed, dereferencing fileRow.folder_id fails instead of throwing NOT_FOUND)
    await expect(
      getFileClassificationStatus(dbHandle.db, staleTokAdmin, crypto.randomUUID())
    ).rejects.toMatchObject({ status: 404, code: 'NOT_FOUND' });

    // folder-ai-policy-repository.ts:2403,2404 — out-of-scope token masked as 404 NOT_FOUND
    await expect(
      getFileClassificationStatus(dbHandle.db, staleTokAdmin, fId)
    ).rejects.toMatchObject({ status: 404, code: 'NOT_FOUND' });

    // folder-ai-policy-repository.ts:2394,2403,2404 — revoked token rejected 401 TOKEN_EXPIRED_OR_REVOKED
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('api_tokens')
        .set({ revoked_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', tok.apiToken.id)
        .execute()
    );
    await expect(
      getFileClassificationStatus(dbHandle.db, staleTokAdmin, fId)
    ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // folder-ai-policy-repository.ts:2421 — uploader inherits accessMode 'full' on file without item.preview
    const uploaderId = `u-fai-upl-${crypto.randomUUID().slice(0, 6)}`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: uploaderId,
          tenant_id: tenantA,
          email: `${uploaderId}@fai.test`,
          display_name: 'Uploader Fai',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: fRes.folderId,
          grantee_type: 'user',
          grantee_id: uploaderId,
          role: 'uploader',
          granted_by: adminUser.id,
        })
        .execute();
    });
    const uploaderUser = {
      id: uploaderId,
      tenantId: tenantA,
      email: `${uploaderId}@fai.test`,
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    await expect(
      getFileClassificationStatus(dbHandle.db, uploaderUser, fId)
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // folder-ai-policy-repository.ts:2455 — folder soft-deleted concurrently under READ COMMITTED between resolveTargetAccess and resolveEffectiveFolderAiPolicyInTx
    const viewerFaiId = `u-fai-vw-${crypto.randomUUID().slice(0, 6)}`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: viewerFaiId,
          tenant_id: tenantA,
          email: `${viewerFaiId}@fai.test`,
          display_name: 'Viewer Fai',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: fRes.folderId,
          grantee_type: 'user',
          grantee_id: viewerFaiId,
          role: 'viewer',
          granted_by: adminUser.id,
        })
        .execute();
    });
    const viewerFaiUser = {
      id: viewerFaiId,
      tenantId: tenantA,
      email: `${viewerFaiId}@fai.test`,
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    let softDeletedFolderInHook = false;
    const permQueryIds = new Set<string>();
    const softDeleteBeforePolicyPlugin: KyselyPlugin = {
      transformQuery(args) {
        if (!softDeletedFolderInHook && JSON.stringify(args.node).includes('permissions')) {
          permQueryIds.add(args.queryId.queryId);
        }
        return args.node;
      },
      async transformResult(args) {
        if (permQueryIds.delete(args.queryId.queryId) && !softDeletedFolderInHook) {
          softDeletedFolderInHook = true;
          await withTenantTransaction(dbHandle.db, tenantA, (stx) =>
            stx
              .updateTable('folders')
              .set({ deleted_at: new Date() })
              .where('tenant_id', '=', tenantA)
              .where('id', '=', fRes.folderId)
              .execute()
          );
        }
        return args.result;
      },
    };
    try {
      await expect(
        getFileClassificationStatus(dbHandle.db.withPlugin(softDeleteBeforePolicyPlugin), viewerFaiUser, fId)
      ).rejects.toMatchObject({ status: 404, code: 'NOT_FOUND' });
      expect(softDeletedFolderInHook).toBe(true);
    } finally {
      await withTenantTransaction(dbHandle.db, tenantA, (stx) =>
        stx
          .updateTable('folders')
          .set({ deleted_at: null })
          .where('tenant_id', '=', tenantA)
          .where('id', '=', fRes.folderId)
          .execute()
      );
    }
  });
});
