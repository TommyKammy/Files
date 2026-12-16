import { applyD1Migrations } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { handleClassifyFile } from '../src/consumers/classification/file-classify';
import { app } from '../src/index';
import { inspectAdminContentFile } from '../src/services/admin-content/actions';
import { AdminContentError } from '../src/services/admin-content/shared';
import {
  canContentEngineExtract,
  ContentEngineClient,
  ContentEngineError,
  estimateZipRequestBytes,
  isWorkersIsolateRuntime,
  MAX_DLP_RULES_PER_BATCH,
  parseContentEngineConfig,
  resetContentEngineClientsForTests,
  setContentEngineFetchForTests,
  WORKERS_SAFE_ZIP_RAW_BYTES,
} from '../src/services/content-engine-client';
import {
  buildZipArchiveWithAdapter,
  CONTENT_ENGINE_MAX_ARCHIVE_PATH_LEN,
} from '../src/services/content-engine-zip';
import {
  DLP_MAX_SCAN_UTF8_BYTES,
  evaluateDlpRulesForFile,
  partitionDlpRulesForEngine,
  scanLegacyCustomPattern,
  scanText,
  truncateUtf8ToMaxBytes,
  validateCustomPattern,
} from '../src/services/dlp-scanner';
import { inspectBufferedDeliveryContentWithDlp } from '../src/services/file-content-access';
import type { OidcEnv } from '../src/types/oidc';

const TENANT_ID = 'tenant-ce-adapter';
const OWNER_ID = 'ce-owner';
const VIEWER_ID = 'ce-viewer';
const OUTSIDER_ID = 'ce-outsider';
const ENGINE_URL = 'http://127.0.0.1:8799';
const ENGINE_TOKEN = 'test-content-engine-internal-token-32bytes-minimum';

function authHeaders(
  userId = OWNER_ID,
  role: 'sys_admin' | 'member' = 'member',
  tenantId = TENANT_ID
): Record<string, string> {
  return {
    'X-Dev-User-Id': userId,
    'X-Dev-User-Role': role,
    'X-Dev-Tenant-Id': tenantId,
    'X-Dev-User-Email': `${userId}@ce.example.com`,
    'Content-Type': 'application/json',
  };
}

function buildTestEnv(overrides: Partial<OidcEnv> = {}): OidcEnv {
  return {
    ...env,
    ENVIRONMENT: 'local',
    ALLOW_DEV_AUTH: 'true',
    APP_ORIGIN: 'http://127.0.0.1:8787',
    STORAGE_MODE: 'local_proxy',
    LOCAL_PROXY_SECRET: 'ce-adapter-local-proxy-secret',
    SESSION_SECRET: 'ce-adapter-session-secret',
    JOBS_QUEUE: { send: async () => {} } as unknown as Queue,
    ...overrides,
  } as OidcEnv;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const input =
    bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
      ? (bytes as Uint8Array<ArrayBuffer>)
      : bytes.slice();
  const digest = await crypto.subtle.digest('SHA-256', input);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Utf8(text: string): Promise<string> {
  return sha256Hex(new TextEncoder().encode(text));
}

async function sha256Base64Payload(b64: string): Promise<string> {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return sha256Hex(bytes);
}

async function createFolderSharedLink(testEnv: OidcEnv, maxDownloads = 1): Promise<string> {
  const res = await app.fetch(
    new Request('http://127.0.0.1:8787/api/shared-links', {
      method: 'POST',
      headers: authHeaders(OWNER_ID),
      body: JSON.stringify({
        targetType: 'folder',
        targetId: 'ce-folder-root',
        accessScope: 'public',
        permissionLevel: 'download',
        maxDownloads,
      }),
    }),
    testEnv
  );
  expect(res.status).toBe(201);
  const body = (await res.json()) as { token: string };
  return body.token;
}

describe('Content Engine Control Plane Adapter & Fault Isolation (Issue 1.4)', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

    await env.BUCKET.put(
      `tenants/${TENANT_ID}/ce/sample.txt`,
      new TextEncoder().encode('Normal internal specification text')
    );
    await env.BUCKET.put(
      `tenants/${TENANT_ID}/ce/binary.png`,
      new Uint8Array([0x89, 0x50, 0x4e, 0x47])
    );

    await env.DB.batch([
      env.DB.prepare(
        "INSERT OR IGNORE INTO tenants (id, name, slug, storage_quota_bytes) VALUES (?, 'CE Tenant', 'ce-tenant', 10000000)"
      ).bind(TENANT_ID),
      env.DB.prepare(
        "INSERT OR IGNORE INTO tenant_policies (tenant_id, ai_classification_mode, enforce_company_only_links, require_watermark_confidential) VALUES (?, 'content_excerpt', 0, 1)"
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, tenant_id, email, display_name, role, status)
         VALUES
           (?, ?, 'ce-owner@ce.example.com', 'CE Owner', 'member', 'active'),
           (?, ?, 'ce-viewer@ce.example.com', 'CE Viewer', 'member', 'active'),
           (?, ?, 'ce-outsider@ce.example.com', 'CE Outsider', 'member', 'active')`
      ).bind(OWNER_ID, TENANT_ID, VIEWER_ID, TENANT_ID, OUTSIDER_ID, TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
         VALUES ('ce-folder-root', ?, NULL, 'CERoot', 0, 1, 'internal', ?)`
      ).bind(TENANT_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES (?, 'ce-folder-root', 'ce-folder-root', 0)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES
           ('cep-owner', ?, 'folder', 'ce-folder-root', 'user', ?, 'owner', ?),
           ('cep-viewer', ?, 'folder', 'ce-folder-root', 'user', ?, 'viewer', ?)`
      ).bind(TENANT_ID, OWNER_ID, OWNER_ID, TENANT_ID, VIEWER_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, created_by, updated_by, current_version_id)
         VALUES
           ('ce-file-1', ?, 'ce-folder-root', 'spec.txt', 'txt', 'text/plain', 34, 'active', 'internal', ?, ?, NULL),
           ('ce-file-bin', ?, 'ce-folder-root', 'logo.png', 'png', 'image/png', 4, 'active', 'internal', ?, ?, NULL),
           ('ce-file-unset', ?, 'ce-folder-root', 'pending.txt', 'txt', 'text/plain', 34, 'active', 'unset', ?, ?, NULL)`
      ).bind(TENANT_ID, OWNER_ID, OWNER_ID, TENANT_ID, OWNER_ID, OWNER_ID, TENANT_ID, OWNER_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO file_versions (id, tenant_id, file_id, version_num, size_bytes, mime_type, r2_object_key, upload_status, uploaded_by)
         VALUES
           ('ce-fv-1', ?, 'ce-file-1', 1, 34, 'text/plain', ?, 'completed', ?),
           ('ce-fv-bin', ?, 'ce-file-bin', 1, 4, 'image/png', ?, 'completed', ?),
           ('ce-fv-unset', ?, 'ce-file-unset', 1, 34, 'text/plain', ?, 'completed', ?)`
      ).bind(
        TENANT_ID,
        `tenants/${TENANT_ID}/ce/sample.txt`,
        OWNER_ID,
        TENANT_ID,
        `tenants/${TENANT_ID}/ce/binary.png`,
        OWNER_ID,
        TENANT_ID,
        `tenants/${TENANT_ID}/ce/sample.txt`,
        OWNER_ID
      ),
      env.DB.prepare("UPDATE files SET current_version_id = 'ce-fv-1' WHERE id = 'ce-file-1'"),
      env.DB.prepare("UPDATE files SET current_version_id = 'ce-fv-bin' WHERE id = 'ce-file-bin'"),
      env.DB.prepare("UPDATE files SET current_version_id = 'ce-fv-unset' WHERE id = 'ce-file-unset'"),
    ]);
  });

  afterEach(async () => {
    setContentEngineFetchForTests(null);
    resetContentEngineClientsForTests();
    await env.DB.batch([
      env.DB.prepare('DELETE FROM dlp_rules WHERE tenant_id = ?').bind(TENANT_ID),
      env.DB.prepare('DELETE FROM security_alerts WHERE tenant_id = ?').bind(TENANT_ID),
      env.DB.prepare('DELETE FROM audit_logs WHERE tenant_id = ?').bind(TENANT_ID),
      env.DB.prepare('DELETE FROM shared_links WHERE tenant_id = ?').bind(TENANT_ID),
      env.DB.prepare('DELETE FROM wopi_sessions WHERE tenant_id = ?').bind(TENANT_ID),
      env.DB.prepare("UPDATE files SET classification = 'unset' WHERE id = 'ce-file-unset'"),
      env.DB.prepare("UPDATE files SET classification = 'internal' WHERE id = 'ce-file-1'"),
      env.DB.prepare(
        "UPDATE tenant_policies SET admin_content_inspect_policy = 'watermark_confidential', require_watermark_confidential = 1 WHERE tenant_id = ?"
      ).bind(TENANT_ID),
    ]);
  });

  it('AC-15: Authorization and core operations work standalone when Content Engine / DLP are disabled', async () => {
    const testEnv = buildTestEnv();

    const listOk = await app.fetch(
      new Request('http://127.0.0.1:8787/api/folders/roots', {
        headers: authHeaders(VIEWER_ID),
      }),
      testEnv
    );
    expect(listOk.status).toBe(200);

    const urlOk = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      testEnv
    );
    expect(urlOk.status).toBe(200);
    const body = (await urlOk.json()) as { url?: string };
    expect(body.url).toBeTruthy();

    // Unauthorized outsider is still rejected by RBAC standalone
    const urlForbidden = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(OUTSIDER_ID),
      }),
      testEnv
    );
    expect(urlForbidden.status).toBe(403);
  });

  it('AC-16 / AC-42: required profile fails closed with 0 bytes on engine down/timeout/downgrade/invalid-config while folders remain available', async () => {
    // 1. Engine unreachable (network error)
    setContentEngineFetchForTests(async () => {
      throw new TypeError('connect ECONNREFUSED 127.0.0.1:8799');
    });
    const requiredDownEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    const blockedRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      requiredDownEnv
    );
    expect(blockedRes.status).toBe(503);
    const blockedBody = (await blockedRes.json()) as { code?: string; url?: string };
    expect(blockedBody.code).toBe('UNAVAILABLE');
    expect(blockedBody.url).toBeUndefined();

    // Normal folder browsing and health continue unaffected
    const foldersWhileDown = await app.fetch(
      new Request('http://127.0.0.1:8787/api/folders/roots', {
        headers: authHeaders(VIEWER_ID),
      }),
      requiredDownEnv
    );
    expect(foldersWhileDown.status).toBe(200);

    const blockedAudit = await env.DB.prepare(
      "SELECT status, metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'file.content_delivery_blocked'"
    )
      .bind(TENANT_ID)
      .first<{ status: string; metadata_json: string }>();
    expect(blockedAudit?.status).toBe('blocked');
    expect(blockedAudit?.metadata_json).toContain('UNAVAILABLE');

    // 2. Engine timeout
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (_input, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    });
    const timeoutEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_TIMEOUT_MS: '100',
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });
    const timeoutRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      timeoutEnv
    );
    expect(timeoutRes.status).toBe(504);
    expect(((await timeoutRes.json()) as { code?: string }).code).toBe('TIMEOUT');

    // 3. Upstream silent downgrade (returns profile: "advisory" when "required" requested) -> 502 INVALID_RESPONSE
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'Normal internal specification text',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      if (url.endsWith('/v1/dlp/scan')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: 'wrong-or-downgraded',
            profile: 'advisory',
            outcome: 'uninspected',
            inputSha256: '0'.repeat(64),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 500 });
    });
    const downgradeRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      })
    );
    expect(downgradeRes.status).toBe(502);
    expect(((await downgradeRes.json()) as { code?: string }).code).toBe('INVALID_RESPONSE');

    // 4. Missing engine URL or invalid profile string never silently downgrades to advisory
    const missingEngineRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({ CONTENT_ENGINE_DLP_PROFILE: 'required' })
    );
    expect(missingEngineRes.status).toBe(503);
    expect(((await missingEngineRes.json()) as { code?: string }).code).toBe('NOT_CONFIGURED');

    const badProfileRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'optional',
      })
    );
    expect(badProfileRes.status).toBe(500);
    expect(((await badProfileRes.json()) as { code?: string }).code).toBe('INVALID_CONFIG');
  });

  it('AC-16 / AC-29: bulkhead limits concurrent engine calls without blocking unrelated routes, and advisory degrades cleanly', async () => {
    let releaseFirst!: () => void;
    const firstEntered = new Promise<void>((resolve) => {
      setContentEngineFetchForTests(async () => {
        resolve();
        await new Promise<void>((r) => {
          releaseFirst = r;
        });
        return new Response(JSON.stringify({}), { status: 503 });
      });
    });

    const envBulkhead = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_MAX_CONCURRENCY: '1',
      CONTENT_ENGINE_TIMEOUT_MS: '2000',
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    const firstCall = app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      envBulkhead
    );
    await firstEntered;

    const secondCall = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      envBulkhead
    );
    expect(secondCall.status).toBe(503);
    expect(((await secondCall.json()) as { code?: string }).code).toBe('CONCURRENCY_LIMIT');

    const folderDuringSaturation = await app.fetch(
      new Request('http://127.0.0.1:8787/api/folders/roots', {
        headers: authHeaders(VIEWER_ID),
      }),
      envBulkhead
    );
    expect(folderDuringSaturation.status).toBe(200);

    releaseFirst();
    await firstCall;

    // Advisory allows delivery while recording dlpDegraded = true when engine is unavailable
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      throw new Error('engine down');
    });
    const advisoryRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'advisory',
      })
    );
    expect(advisoryRes.status).toBe(200);
    const advisoryBody = (await advisoryRes.json()) as { url?: string };
    expect(advisoryBody.url).toBeTruthy();

    const dlpDegradedAudit = await env.DB.prepare(
      "SELECT metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'file.download' ORDER BY created_at DESC LIMIT 1"
    )
      .bind(TENANT_ID)
      .first<{ metadata_json: string }>();
    expect(dlpDegradedAudit?.metadata_json).toContain('"dlpDegraded":true');
  });

  it('AC-16 / AC-18: ZIP adapter routes verify SHA-256 on success, fail closed on tampering/outage, and preserve shared link quota', async () => {
    const fakeZip = new TextEncoder().encode('PK\x03\x04fake-deflate-zip-payload');
    const fakeZipSha = await sha256Hex(fakeZip);
    const token = await createFolderSharedLink(buildTestEnv(), 1);

    // 1. Tampered x-content-sha256 rejected with 502 INVALID_RESPONSE & shared link quota stays 0
    setContentEngineFetchForTests(async () => {
      return new Response(fakeZip, {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'x-content-sha256': 'f'.repeat(64),
        },
      });
    });
    const requiredZipEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_ZIP_MODE: 'required',
    });

    const badShaRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${token}/zip`),
      requiredZipEnv
    );
    expect(badShaRes.status).toBe(502);
    expect(((await badShaRes.json()) as { code?: string }).code).toBe('INVALID_RESPONSE');

    const linkAfterFail = await env.DB.prepare(
      'SELECT download_count FROM shared_links WHERE tenant_id = ?'
    )
      .bind(TENANT_ID)
      .first<{ download_count: number }>();
    expect(linkAfterFail?.download_count).toBe(0);

    // 2. Engine down fails closed on workspace download-zip (0 bytes, no fallback to TS ZIP)
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      throw new Error('connect refused');
    });
    const wsZipDown = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/download-zip', {
        method: 'POST',
        headers: authHeaders(OWNER_ID),
        body: JSON.stringify({ items: [{ type: 'folder', id: 'ce-folder-root' }] }),
      }),
      requiredZipEnv
    );
    expect(wsZipDown.status).toBe(503);
    expect(((await wsZipDown.json()) as { code?: string }).code).toBe('UNAVAILABLE');

    // 3. Valid engine response passes SHA-256 check, sets X-Content-SHA256, and consumes shared link quota once
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      return new Response(fakeZip, {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'x-content-sha256': fakeZipSha,
          'x-zip-entry-count': '2',
          'x-zip-compression': 'deflate',
        },
      });
    });
    const okZipRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${token}/zip`),
      requiredZipEnv
    );
    expect(okZipRes.status).toBe(200);
    expect(okZipRes.headers.get('X-Content-SHA256')).toBe(fakeZipSha);
    expect(new Uint8Array(await okZipRes.arrayBuffer())).toEqual(fakeZip);
  });

  it('AC-29: Circuit breaker ignores 4xx client errors, opens on availability failures, and recovers via single half-open probe', async () => {
    let nowMs = 1_000_000;
    let mode: '422' | '503' | '200' = '422';
    let fetchCount = 0;

    const client = new ContentEngineClient(
      parseContentEngineConfig({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD: '2',
        CONTENT_ENGINE_CIRCUIT_RESET_MS: '5000',
      })!,
      {
        now: () => nowMs,
        fetchFn: async () => {
          fetchCount += 1;
          if (mode === '422') {
            return new Response(JSON.stringify({ message: 'bad pdf' }), { status: 422 });
          }
          if (mode === '503') {
            return new Response(JSON.stringify({ message: 'busy' }), { status: 503 });
          }
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              service: 'files-content-engine',
              contractVersion: '1',
              status: 'ok',
              capabilities: { zip: true, extract: true, dlp: true },
              limits: { maxBodyBytes: 1024, requestTimeoutMs: 5000, maxConcurrency: 8 },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        },
      }
    );

    // 422 client errors do NOT trip the circuit breaker
    for (let i = 0; i < 3; i += 1) {
      await expect(
        client.extractText({
          tenantId: TENANT_ID,
          operationId: `op-422-${i}`,
          mimeType: 'application/pdf',
          fileName: 'bad.pdf',
          maxOutputChars: 100,
          bytes: new Uint8Array([1, 2, 3]),
        })
      ).rejects.toMatchObject({ code: 'UNSUPPORTED_FORMAT', status: 422 });
    }
    expect(client.getDiagnostics().circuitState).toBe('closed');
    expect(client.getDiagnostics().consecutiveFailures).toBe(0);

    // 2 consecutive 503s open the circuit
    mode = '503';
    for (let i = 0; i < 2; i += 1) {
      await expect(client.health()).rejects.toBeInstanceOf(ContentEngineError);
    }
    expect(client.getDiagnostics().circuitState).toBe('open');

    const countBeforeOpen = fetchCount;
    await expect(client.health()).rejects.toMatchObject({ code: 'CIRCUIT_OPEN', status: 503 });
    expect(fetchCount).toBe(countBeforeOpen); // fast-fail without hitting fetch

    // After cooldown, half-open probe succeeds and closes the circuit
    nowMs += 5001;
    mode = '200';
    const health = await client.health();
    expect(health.status).toBe('ok');
    expect(client.getDiagnostics().circuitState).toBe('closed');
    expect(client.getDiagnostics().consecutiveFailures).toBe(0);
  });

  it('AC-16 / AC-18: classify consumer retries on required DLP outage and persists safe non-PII alerts on match', async () => {
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, action, enabled, created_by)
       VALUES ('ce-rule-cc', ?, 'Card Rule', 'builtin_credit_card', 'escalate_confidential', 1, ?)`
    )
      .bind(TENANT_ID, OWNER_ID)
      .run();

    // 1. Required DLP failure returns 'retry' in handleClassifyFile and throws in evaluateDlpRulesForFile
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/v1/extract')) {
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
        };
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 10,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'sample',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      throw new Error('dlp down');
    });

    const requiredConsumerEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    await expect(
      evaluateDlpRulesForFile(
        env.DB,
        TENANT_ID,
        { fileId: 'ce-file-unset', fileName: 'pending.txt', excerpt: 'sample', actorId: null },
        { env: requiredConsumerEnv, profile: 'required' }
      )
    ).rejects.toMatchObject({ code: 'UNAVAILABLE' });

    const queueRes = await handleClassifyFile(
      {
        type: 'classify_file',
        tenantId: TENANT_ID,
        fileId: 'ce-file-unset',
        versionId: 'ce-fv-unset',
        r2ObjectKey: `tenants/${TENANT_ID}/ce/sample.txt`,
        mimeType: 'text/plain',
        fileName: 'pending.txt',
        extension: 'txt',
      },
      requiredConsumerEnv
    );
    expect(queueRes).toBe('retry');

    // 2. When Rust returns escalate findings, D1 alert/audit contains no raw PII and file escalates
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (_input, init) => {
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        text?: string;
      };
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'escalate',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: true,
          findings: [
            {
              ruleId: 'ce-rule-cc',
              ruleName: 'Card Rule',
              patternType: 'builtin_credit_card',
              action: 'escalate_confidential',
              matchCount: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const evalRes = await evaluateDlpRulesForFile(
      env.DB,
      TENANT_ID,
      {
        fileId: 'ce-file-unset',
        fileName: 'pending.txt',
        excerpt: 'card 4111-1111-1111-1111',
        actorId: null,
      },
      { env: requiredConsumerEnv, profile: 'required' }
    );
    expect(evalRes).toEqual({ matchedRuleIds: ['ce-rule-cc'], escalated: true });

    const alertRow = await env.DB.prepare(
      'SELECT details_json FROM security_alerts WHERE tenant_id = ? AND target_id = ?'
    )
      .bind(TENANT_ID, 'ce-file-unset')
      .first<{ details_json: string }>();
    expect(alertRow?.details_json).toContain('Card Rule');
    expect(alertRow?.details_json).not.toContain('4111');
  });

  it('PR #10 regression: required fails closed on unextractable format and truncated extraction while advisory degrades cleanly', async () => {
    let fetchCalled = false;
    setContentEngineFetchForTests(async () => {
      fetchCalled = true;
      return new Response('{}', { status: 500 });
    });

    // 1. Non-extractable format (image/png) fails closed under required without calling engine
    const unsupportedRequired = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-bin/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      })
    );
    expect(unsupportedRequired.status).toBe(422);
    expect(((await unsupportedRequired.json()) as { code?: string }).code).toBe('UNSUPPORTED_FORMAT');
    expect(fetchCalled).toBe(false);

    // Non-extractable format under advisory scans filename and records dlpDegraded + UNSUPPORTED_FORMAT
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (_input, init) => {
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        text?: string;
      };
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'advisory',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });
    const unsupportedAdvisory = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-bin/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'advisory',
      })
    );
    expect(unsupportedAdvisory.status).toBe(200);
    const unsupportedAudit = await env.DB.prepare(
      "SELECT metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'file.download' ORDER BY created_at DESC LIMIT 1"
    )
      .bind(TENANT_ID)
      .first<{ metadata_json: string }>();
    expect(unsupportedAudit?.metadata_json).toContain('"dlpDegraded":true');
    expect(unsupportedAudit?.metadata_json).toContain('"dlpErrorCode":"UNSUPPORTED_FORMAT"');

    // 2. Truncated extract output fails closed under required (413 LIMIT_EXCEEDED) and degrades under advisory
    resetContentEngineClientsForTests();
    let seenMaxOutputChars = 0;
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        maxOutputChars?: number;
        profile?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        seenMaxOutputChars = reqBody.maxOutputChars ?? 0;
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 1_000_000,
            truncated: true,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'partial content',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: reqBody.profile ?? 'advisory',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const truncatedRequired = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      })
    );
    expect(truncatedRequired.status).toBe(413);
    expect(seenMaxOutputChars).toBe(1_000_000);
    const truncatedReqBody = (await truncatedRequired.json()) as { code?: string; url?: string };
    expect(truncatedReqBody.code).toBe('LIMIT_EXCEEDED');
    expect(truncatedReqBody.url).toBeUndefined();

    const truncatedAdvisory = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'advisory',
      })
    );
    expect(truncatedAdvisory.status).toBe(200);
    const truncatedAudit = await env.DB.prepare(
      "SELECT metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'file.download' ORDER BY created_at DESC LIMIT 1"
    )
      .bind(TENANT_ID)
      .first<{ metadata_json: string }>();
    expect(truncatedAudit?.metadata_json).toContain('"dlpDegraded":true');
    expect(truncatedAudit?.metadata_json).toContain('"dlpErrorCode":"LIMIT_EXCEEDED"');
  });

  it('PR #10 regression: head pre-check avoids reading oversized R2 objects and ZIP preflight respects base64 body bounds', async () => {
    let getCalled = false;
    const oversizedBucket = {
      head: async () => ({ size: 20 * 1024 * 1024 + 1 }),
      get: async () => {
        getCalled = true;
        throw new Error('BUCKET.get should not be called for oversized head.size');
      },
    } as unknown as R2Bucket;

    const oversizedRequired = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        BUCKET: oversizedBucket,
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      })
    );
    expect(oversizedRequired.status).toBe(413);
    expect(((await oversizedRequired.json()) as { code?: string }).code).toBe('LIMIT_EXCEEDED');
    expect(getCalled).toBe(false);

    const oversizedAdvisory = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        BUCKET: oversizedBucket,
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'advisory',
      })
    );
    expect(oversizedAdvisory.status).toBe(200);
    expect(getCalled).toBe(false);

    // 100 MiB raw ZIP entry fits inside default 144 MiB base64 JSON envelope
    const estimated100Mib = estimateZipRequestBytes({
      tenantId: TENANT_ID,
      operationId: 'zip-100mib-check',
      entries: [
        {
          archivePath: 'large/bundle.bin',
          data: { byteLength: 100 * 1024 * 1024 } as Uint8Array,
        },
      ],
    });
    expect(estimated100Mib).toBeLessThan(144 * 1024 * 1024);

    // Narrowed CONTENT_ENGINE_MAX_BODY_BYTES falls back in auto mode and fails closed 413 in required mode
    let zipFetchCalled = false;
    setContentEngineFetchForTests(async () => {
      zipFetchCalled = true;
      return new Response('{}', { status: 500 });
    });

    const autoFallbackZip = await buildZipArchiveWithAdapter(
      {
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_MAX_BODY_BYTES: '100',
        CONTENT_ENGINE_ZIP_MODE: 'auto',
      },
      {
        tenantId: TENANT_ID,
        operationId: 'zip-auto-narrow',
        maxTotalBytes: 1024 * 1024,
        entries: [{ path: 'hello.txt', data: new TextEncoder().encode('hello zip world') }],
      }
    );
    expect(autoFallbackZip.usedEngine).toBe(false);
    expect(autoFallbackZip.archiveBytes.byteLength).toBeGreaterThan(0);
    expect(zipFetchCalled).toBe(false);

    await expect(
      buildZipArchiveWithAdapter(
        {
          CONTENT_ENGINE_BASE_URL: ENGINE_URL,
          CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
          CONTENT_ENGINE_MAX_BODY_BYTES: '100',
          CONTENT_ENGINE_ZIP_MODE: 'required',
        },
        {
          tenantId: TENANT_ID,
          operationId: 'zip-req-narrow',
          maxTotalBytes: 1024 * 1024,
          entries: [{ path: 'hello.txt', data: new TextEncoder().encode('hello zip world') }],
        }
      )
    ).rejects.toMatchObject({ code: 'LIMIT_EXCEEDED', status: 413 });
    expect(zipFetchCalled).toBe(false);
  });

  it('PR #10 regression: admin inspect enforces deny_confidential and watermark_confidential using post-DLP classification before minting URL', async () => {
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, action, enabled, created_by)
       VALUES ('ce-rule-admin-esc', ?, 'Card Rule', 'builtin_credit_card', 'escalate_confidential', 1, ?)`
    )
      .bind(TENANT_ID, OWNER_ID)
      .run();

    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'card 4111-1111-1111-1111',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'escalate',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: true,
          findings: [
            {
              ruleId: 'ce-rule-admin-esc',
              ruleName: 'Card Rule',
              patternType: 'builtin_credit_card',
              action: 'escalate_confidential',
              matchCount: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const adminActor = {
      id: OWNER_ID,
      tenantId: TENANT_ID,
      email: 'ce-owner@ce.example.com',
      displayName: 'CE Owner',
      role: 'sys_admin' as const,
      userType: 'member' as const,
      ipAddress: '127.0.0.1',
    };
    const inspectEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    // 1. deny_confidential blocks post-DLP escalated file before minting URL
    await env.DB.prepare(
      "UPDATE tenant_policies SET admin_content_inspect_policy = 'deny_confidential' WHERE tenant_id = ?"
    )
      .bind(TENANT_ID)
      .run();

    await expect(
      inspectAdminContentFile(inspectEnv, adminActor, 'ce-file-1', 'security compliance check')
    ).rejects.toMatchObject({ status: 403, code: 'CONFIDENTIAL_INSPECT_DISABLED' });

    const blockedAdminAudit = await env.DB.prepare(
      "SELECT status, classification_snapshot, metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'admin.content.inspect' ORDER BY created_at DESC LIMIT 1"
    )
      .bind(TENANT_ID)
      .first<{ status: string; classification_snapshot: string; metadata_json: string }>();
    expect(blockedAdminAudit?.status).toBe('blocked');
    expect(blockedAdminAudit?.classification_snapshot).toBe('confidential');
    expect(blockedAdminAudit?.metadata_json).toContain('CONFIDENTIAL_INSPECT_DISABLED');

    // 2. watermark_confidential enforces watermark even when require_watermark_confidential = 0
    await env.DB.batch([
      env.DB.prepare("UPDATE files SET classification = 'internal' WHERE id = 'ce-file-1'"),
      env.DB.prepare(
        "UPDATE tenant_policies SET admin_content_inspect_policy = 'watermark_confidential', require_watermark_confidential = 0 WHERE tenant_id = ?"
      ).bind(TENANT_ID),
    ]);

    const inspectAllowed = await inspectAdminContentFile(
      inspectEnv,
      adminActor,
      'ce-file-1',
      'watermark compliance check'
    );
    expect(inspectAllowed.ok).toBe(true);
    expect(inspectAllowed.classification).toBe('confidential');
    expect(inspectAllowed.watermarkRequired).toBe(true);
    expect(inspectAllowed.watermarkText).toContain('ce-owner@ce.example.com');
  });

  it('PR #10 regression: required classification propagates extraction failure to retry even when /v1/dlp/scan succeeds', async () => {
    let dlpScanCalled = false;
    setContentEngineFetchForTests(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/v1/extract')) {
        return new Response(JSON.stringify({ message: 'extract overloaded' }), { status: 503 });
      }
      if (url.endsWith('/v1/dlp/scan')) {
        dlpScanCalled = true;
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: 'should-not-run',
            profile: 'required',
            outcome: 'allow',
            inputSha256: '0'.repeat(64),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response('{}', { status: 500 });
    });

    const requiredEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    const outcome = await handleClassifyFile(
      {
        type: 'classify_file',
        tenantId: TENANT_ID,
        fileId: 'ce-file-unset',
        versionId: 'ce-fv-unset',
        r2ObjectKey: `tenants/${TENANT_ID}/ce/sample.txt`,
        mimeType: 'text/plain',
        fileName: 'pending.txt',
        extension: 'txt',
      },
      requiredEnv
    );
    expect(outcome).toBe('retry');
    expect(dlpScanCalled).toBe(false);

    const fileAfterRetry = await env.DB.prepare(
      'SELECT classification FROM files WHERE tenant_id = ? AND id = ?'
    )
      .bind(TENANT_ID, 'ce-file-unset')
      .first<{ classification: string }>();
    expect(fileAfterRetry?.classification).toBe('unset');
  });

  it('PR #10 regression: Workers isolate enforces inline ZIP serialization memory cap cleanly in auto and required modes', async () => {
    expect(isWorkersIsolateRuntime()).toBe(true);

    let fetchCalled = false;
    setContentEngineFetchForTests(async () => {
      fetchCalled = true;
      return new Response('{}', { status: 500 });
    });

    // 16 MiB + 1 KiB exceeds Workers isolate inline JSON threshold even under 144 MiB default server cap
    const overWorkersCapPayload = new Uint8Array(WORKERS_SAFE_ZIP_RAW_BYTES + 1024);

    const autoZip = await buildZipArchiveWithAdapter(
      {
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_ZIP_MODE: 'auto',
      },
      {
        tenantId: TENANT_ID,
        operationId: 'zip-workers-auto-cap',
        maxTotalBytes: 100 * 1024 * 1024,
        entries: [{ path: 'large.bin', data: overWorkersCapPayload }],
      }
    );
    expect(autoZip.usedEngine).toBe(false);
    expect(autoZip.archiveBytes.byteLength).toBeGreaterThan(overWorkersCapPayload.byteLength);
    expect(fetchCalled).toBe(false);

    await expect(
      buildZipArchiveWithAdapter(
        {
          CONTENT_ENGINE_BASE_URL: ENGINE_URL,
          CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
          CONTENT_ENGINE_ZIP_MODE: 'required',
        },
        {
          tenantId: TENANT_ID,
          operationId: 'zip-workers-req-cap',
          maxTotalBytes: 100 * 1024 * 1024,
          entries: [{ path: 'large.bin', data: overWorkersCapPayload }],
        }
      )
    ).rejects.toMatchObject({ code: 'LIMIT_EXCEEDED', status: 413 });
    expect(fetchCalled).toBe(false);
  });

  it('PR #10 regression: workspace and shared-link ZIP routes enforce required DLP before archive delivery (including disabled ZIP mode)', async () => {
    const token = await createFolderSharedLink(buildTestEnv(), 1);

    // 1. Workspace ZIP rejects uninspectable image/png with 422 even when CONTENT_ENGINE_ZIP_MODE=disabled
    let engineCalledForPng = false;
    setContentEngineFetchForTests(async () => {
      engineCalledForPng = true;
      return new Response('{}', { status: 500 });
    });
    const requiredLegacyZipEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
      CONTENT_ENGINE_ZIP_MODE: 'disabled',
    });

    const wsPngRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/download-zip', {
        method: 'POST',
        headers: authHeaders(OWNER_ID),
        body: JSON.stringify({ items: [{ type: 'file', id: 'ce-file-bin' }] }),
      }),
      requiredLegacyZipEnv
    );
    expect(wsPngRes.status).toBe(422);
    expect(((await wsPngRes.json()) as { code?: string }).code).toBe('UNSUPPORTED_FORMAT');
    expect(engineCalledForPng).toBe(false);

    // 2. Workspace ZIP rejects extractable file with 503 UNAVAILABLE when engine is down under required DLP
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      throw new Error('connect refused');
    });
    const wsDownRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/download-zip', {
        method: 'POST',
        headers: authHeaders(OWNER_ID),
        body: JSON.stringify({ items: [{ type: 'file', id: 'ce-file-1' }] }),
      }),
      requiredLegacyZipEnv
    );
    expect(wsDownRes.status).toBe(503);
    expect(((await wsDownRes.json()) as { code?: string }).code).toBe('UNAVAILABLE');

    // 3. Shared-link folder ZIP rejects uninspectable logo.png (422), and a clean folder's post-DLP escalated confidential file blocks with 403 while preserving download_count = 0
    const shareUnsupportedRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${token}/zip`),
      requiredLegacyZipEnv
    );
    expect(shareUnsupportedRes.status).toBe(422);
    expect(((await shareUnsupportedRes.json()) as { code?: string }).code).toBe(
      'UNSUPPORTED_FORMAT'
    );

    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
         VALUES ('ce-folder-esc', ?, NULL, 'CEEscFolder', 0, 1, 'internal', ?)`
      ).bind(TENANT_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES (?, 'ce-folder-esc', 'ce-folder-esc', 0)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('cep-esc-owner', ?, 'folder', 'ce-folder-esc', 'user', ?, 'owner', ?)`
      ).bind(TENANT_ID, OWNER_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, created_by, updated_by, current_version_id)
         VALUES ('ce-file-esc', ?, 'ce-folder-esc', 'escalate.txt', 'txt', 'text/plain', 34, 'active', 'internal', ?, ?, 'ce-fv-esc')`
      ).bind(TENANT_ID, OWNER_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO file_versions (id, tenant_id, file_id, version_num, size_bytes, mime_type, r2_object_key, upload_status, uploaded_by)
         VALUES ('ce-fv-esc', ?, 'ce-file-esc', 1, 34, 'text/plain', ?, 'completed', ?)`
      ).bind(TENANT_ID, `tenants/${TENANT_ID}/ce/sample.txt`, OWNER_ID),
      env.DB.prepare(
        `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, action, enabled, created_by)
         VALUES ('ce-rule-zip-esc', ?, 'Card Rule', 'builtin_credit_card', 'escalate_confidential', 1, ?)`
      ).bind(TENANT_ID, OWNER_ID),
    ]);

    const escShareCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/shared-links', {
        method: 'POST',
        headers: authHeaders(OWNER_ID),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: 'ce-folder-esc',
          accessScope: 'public',
          permissionLevel: 'download',
          maxDownloads: 1,
        }),
      }),
      buildTestEnv()
    );
    expect(escShareCreate.status).toBe(201);
    const { token: escToken } = (await escShareCreate.json()) as { token: string };

    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'card 4111-1111-1111-1111',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'escalate',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: true,
          findings: [
            {
              ruleId: 'ce-rule-zip-esc',
              ruleName: 'Card Rule',
              patternType: 'builtin_credit_card',
              action: 'escalate_confidential',
              matchCount: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const shareEscRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${escToken}/zip`),
      requiredLegacyZipEnv
    );
    expect(shareEscRes.status).toBe(403);
    expect(((await shareEscRes.json()) as { code?: string }).code).toBe('DOWNLOAD_DISABLED');

    const linkAfterBlock = await env.DB.prepare(
      'SELECT download_count FROM shared_links WHERE tenant_id = ? AND target_id = ?'
    )
      .bind(TENANT_ID, 'ce-folder-esc')
      .first<{ download_count: number }>();
    expect(linkAfterBlock?.download_count).toBe(0);
    await env.DB.prepare("UPDATE files SET classification = 'internal' WHERE id = 'ce-file-esc'").run();
  });

  it('PR #10 regression: scanDlp batches >50 rules without dropping rules and ZIP supports >512-char paths', async () => {
    expect(MAX_DLP_RULES_PER_BATCH).toBe(50);

    const seenBatches: Array<{ ruleCount: number; operationId: string }> = [];
    const sha = await sha256Utf8('4111-1111-1111-1111');
    const client = new ContentEngineClient(
      parseContentEngineConfig({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      })!,
      {
        fetchFn: async (_input, init) => {
          const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
            operationId: string;
            rules: Array<{ ruleId: string; ruleName: string; patternType: string; action: string }>;
          };
          expect(reqBody.rules.length).toBeLessThanOrEqual(MAX_DLP_RULES_PER_BATCH);
          expect(reqBody.operationId.length).toBeLessThanOrEqual(128);
          seenBatches.push({ ruleCount: reqBody.rules.length, operationId: reqBody.operationId });

          const batchNum = seenBatches.length;
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              profile: 'required',
              outcome: batchNum === 1 ? 'alert' : 'escalate',
              inputSha256: sha,
              matched: true,
              findings: [
                {
                  ruleId: reqBody.rules[0]!.ruleId,
                  ruleName: reqBody.rules[0]!.ruleName,
                  patternType: 'builtin_credit_card',
                  action: batchNum === 1 ? 'alert' : 'escalate_confidential',
                  matchCount: 1,
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        },
      }
    );

    const rules = Array.from({ length: 65 }, (_, idx) => ({
      ruleId: `rule-${idx + 1}`,
      ruleName: `Rule ${idx + 1}`,
      patternType: 'builtin_credit_card' as const,
      action: idx < 50 ? ('alert' as const) : ('escalate_confidential' as const),
    }));

    const scanRes = await client.scanDlp({
      tenantId: TENANT_ID,
      operationId: 'op-long-'.padEnd(125, 'x'),
      classification: 'internal',
      profile: 'required',
      text: '4111-1111-1111-1111',
      rules,
    });

    expect(seenBatches.map((b) => b.ruleCount)).toEqual([50, 15]);
    expect(scanRes.outcome).toBe('escalate');
    expect(scanRes.matched).toBe(true);
    expect(scanRes.findings.map((f) => f.ruleId)).toEqual(['rule-1', 'rule-51']);

    // >512-char nested archive path succeeds via engine adapter; >8192-char path falls back cleanly in auto mode
    const deepPath700 = `${'folder-segment/'.repeat(45)}report.txt`;
    expect(deepPath700.length).toBeGreaterThan(512);
    expect(deepPath700.length).toBeLessThan(CONTENT_ENGINE_MAX_ARCHIVE_PATH_LEN);

    const fakeZip = new TextEncoder().encode('PK\x03\x04deep-path-zip');
    const fakeZipSha = await sha256Hex(fakeZip);
    let zipPathSent: string | null = null;
    setContentEngineFetchForTests(async (_input, init) => {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as {
        entries?: Array<{ archivePath: string }>;
      };
      zipPathSent = parsed.entries?.[0]?.archivePath ?? null;
      return new Response(fakeZip, {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'x-content-sha256': fakeZipSha,
        },
      });
    });

    const deepZipRes = await buildZipArchiveWithAdapter(
      {
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_ZIP_MODE: 'required',
      },
      {
        tenantId: TENANT_ID,
        operationId: 'zip-deep-700',
        maxTotalBytes: 1024 * 1024,
        entries: [{ path: deepPath700, data: new TextEncoder().encode('ok') }],
      }
    );
    expect(deepZipRes.usedEngine).toBe(true);
    expect(zipPathSent).toBe(deepPath700);

    const hugePath = `${'d/'.repeat(4100)}file.txt`;
    expect([...hugePath].length).toBeGreaterThan(CONTENT_ENGINE_MAX_ARCHIVE_PATH_LEN);
    const hugeFallback = await buildZipArchiveWithAdapter(
      {
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_ZIP_MODE: 'auto',
      },
      {
        tenantId: TENANT_ID,
        operationId: 'zip-huge-fallback',
        maxTotalBytes: 1024 * 1024,
        entries: [{ path: hugePath, data: new TextEncoder().encode('ok') }],
      }
    );
    expect(hugeFallback.usedEngine).toBe(false);
    expect(hugeFallback.archiveBytes.byteLength).toBeGreaterThan(0);
  });

  it('PR #10 regression: single-file shared-link delivery enforces required DLP before quota consumption and URL issuance', async () => {
    const createFileShare = async (
      fileId: string,
      accessScope: 'public' | 'company_only' = 'public'
    ): Promise<string> => {
      const res = await app.fetch(
        new Request('http://127.0.0.1:8787/api/shared-links', {
          method: 'POST',
          headers: authHeaders(OWNER_ID),
          body: JSON.stringify({
            targetType: 'file',
            targetId: fileId,
            accessScope,
            permissionLevel: 'download',
            maxDownloads: 1,
          }),
        }),
        buildTestEnv()
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { token: string }).token;
    };

    const binToken = await createFileShare('ce-file-bin', 'public');
    const txtToken = await createFileShare('ce-file-1', 'public');
    const companyToken = await createFileShare('ce-file-1', 'company_only');

    // 1. Uninspectable file fails closed 422 without calling engine or consuming quota
    let engineCalled = false;
    setContentEngineFetchForTests(async () => {
      engineCalled = true;
      return new Response('{}', { status: 500 });
    });
    const reqEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
      LLM_PROVIDER: 'workers_ai',
      AI: {
        run: async () => ({
          response: JSON.stringify({
            suggestedLabel: 'internal',
            confidence: 0.9,
            reason: 'empty file clean scan',
          }),
        }),
      } as unknown as Ai,
    });

    const binUrlRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${binToken}/url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intent: 'download' }),
      }),
      reqEnv
    );
    expect(binUrlRes.status).toBe(422);
    expect(((await binUrlRes.json()) as { code?: string }).code).toBe('UNSUPPORTED_FORMAT');
    expect(engineCalled).toBe(false);

    // 2. Engine outage blocks single-file share download & preview with 503 and preserves download_count = 0
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      throw new Error('engine unreachable');
    });
    const downRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${txtToken}/url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intent: 'download' }),
      }),
      reqEnv
    );
    expect(downRes.status).toBe(503);
    const downBody = (await downRes.json()) as { code?: string; url?: string };
    expect(downBody.code).toBe('UNAVAILABLE');
    expect(downBody.url).toBeUndefined();

    const shareAfterFail = await env.DB.prepare(
      "SELECT download_count FROM shared_links WHERE tenant_id = ? AND target_id = 'ce-file-1'"
    )
      .bind(TENANT_ID)
      .first<{ download_count: number }>();
    expect(shareAfterFail?.download_count).toBe(0);

    // 3. Clean scan escalating classification updates requireWatermark & effective file.classification
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, action, enabled, created_by)
       VALUES ('ce-rule-share-esc', ?, 'Card Rule', 'builtin_credit_card', 'escalate_confidential', 1, ?)`
    )
      .bind(TENANT_ID, OWNER_ID)
      .run();

    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'card 4111-1111-1111-1111',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'escalate',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: true,
          findings: [
            {
              ruleId: 'ce-rule-share-esc',
              ruleName: 'Card Rule',
              patternType: 'builtin_credit_card',
              action: 'escalate_confidential',
              matchCount: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    // 3. Escalation to confidential revokes public link (410, 0 URL), while company_only preview gets watermarked stream
    const publicEscRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${txtToken}/url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intent: 'download' }),
      }),
      reqEnv
    );
    expect(publicEscRes.status).toBe(410);
    const publicEscBody = (await publicEscRes.json()) as { code?: string; url?: string };
    expect(publicEscBody.code).toBe('LINK_REVOKED');
    expect(publicEscBody.url).toBeUndefined();

    // company_only preview succeeds with requireWatermark: true and confidential classification
    const companyPreviewRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/s/${companyToken}/url`, {
        method: 'POST',
        headers: authHeaders(VIEWER_ID),
        body: JSON.stringify({ intent: 'preview' }),
      }),
      reqEnv
    );
    expect(companyPreviewRes.status).toBe(200);
    const companyPreviewBody = (await companyPreviewRes.json()) as {
      url?: string;
      requireWatermark?: boolean;
      downloadCount?: number;
      file?: { classification?: string };
    };
    expect(companyPreviewBody.url).toBeTruthy();
    expect(companyPreviewBody.requireWatermark).toBe(true);
    expect(companyPreviewBody.downloadCount).toBe(0);
    expect(companyPreviewBody.file?.classification).toBe('confidential');
  });

  it('PR #10 regression: zero-byte extractable files skip /v1/extract while still running DLP filename scan, and legacy zero-length custom regexes are safely partitioned', async () => {
    // 1. validateCustomPattern rejects zero-length-matching custom patterns on admission/test
    expect(validateCustomPattern('\\d*')).not.toBeNull();
    expect(validateCustomPattern('a.*b|\\b')).not.toBeNull();
    expect(validateCustomPattern('PROJ-\\d{4}')).toBeNull();

    // Seed a zero-byte R2 object + file
    await env.BUCKET.put(`tenants/${TENANT_ID}/ce/empty.txt`, new Uint8Array(0));
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, created_by, updated_by, current_version_id)
         VALUES ('ce-file-empty', ?, 'ce-folder-root', 'empty.txt', 'txt', 'text/plain', 0, 'active', 'unset', ?, ?, 'ce-fv-empty')`
      ).bind(TENANT_ID, OWNER_ID, OWNER_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO file_versions (id, tenant_id, file_id, version_num, size_bytes, mime_type, r2_object_key, upload_status, uploaded_by)
         VALUES ('ce-fv-empty', ?, 'ce-file-empty', 1, 0, 'text/plain', ?, 'completed', ?)`
      ).bind(TENANT_ID, `tenants/${TENANT_ID}/ce/empty.txt`, OWNER_ID),
      env.DB.prepare(
        `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by)
         VALUES
           ('ce-rule-legacy-zero', ?, 'LegacyZeroLen', 'custom_regex', '\\d*', 'alert', 1, ?),
           ('ce-rule-strict-prefix', ?, 'StrictPrefix', 'custom_regex', 'spec\\.txt', 'alert', 1, ?)`
      ).bind(TENANT_ID, OWNER_ID, TENANT_ID, OWNER_ID),
    ]);

    let extractCalled = false;
    const forwardedRuleIds: string[] = [];
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
        rules?: Array<{ ruleId: string }>;
      };
      if (url.endsWith('/v1/extract')) {
        extractCalled = true;
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 15,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'spec 12345 body',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      for (const r of reqBody.rules ?? []) {
        forwardedRuleIds.push(r.ruleId);
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const reqEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
      LLM_PROVIDER: 'workers_ai',
      AI: {
        run: async () => ({
          response: JSON.stringify({
            suggestedLabel: 'internal',
            confidence: 0.9,
            reason: 'empty file clean scan',
          }),
        }),
      } as unknown as Ai,
    });

    // Zero-byte file download must succeed under required without calling /v1/extract
    const emptyRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-empty/content-url?intent=download', {
        headers: authHeaders(VIEWER_ID),
      }),
      reqEnv
    );
    expect(emptyRes.status).toBe(200);
    expect(((await emptyRes.json()) as { url?: string }).url).toBeTruthy();
    expect(extractCalled).toBe(false);
    expect(forwardedRuleIds).toEqual(['ce-rule-strict-prefix']);

    // Classification consumer also skips /v1/extract on zero-byte file
    const classifyEmptyRes = await handleClassifyFile(
      {
        type: 'classify_file',
        tenantId: TENANT_ID,
        fileId: 'ce-file-empty',
        versionId: 'ce-fv-empty',
        r2ObjectKey: `tenants/${TENANT_ID}/ce/empty.txt`,
        mimeType: 'text/plain',
        fileName: 'empty.txt',
        extension: 'txt',
      },
      reqEnv
    );
    expect(classifyEmptyRes).toBe('ack');
    expect(extractCalled).toBe(false);

    // Non-empty file evaluates both compatible engine rules and legacy zero-length rules safely
    const evalMixed = await evaluateDlpRulesForFile(
      env.DB,
      TENANT_ID,
      { fileId: 'ce-file-1', fileName: 'spec.txt', excerpt: 'order 12345', actorId: OWNER_ID },
      { env: reqEnv, profile: 'required' }
    );
    expect(evalMixed.matchedRuleIds).toContain('ce-rule-legacy-zero');
    expect(forwardedRuleIds.filter((id) => id === 'ce-rule-legacy-zero')).toEqual([]);
  });

  it('PR #10 regression: preserves JS custom-regex word-boundary semantics, normalizes Windows drive-like ZIP paths, and binds required URLs to inspected ETag', async () => {
    // 1. Word-boundary custom regex (`\bSECRET\b`) matches Japanese-adjacent text consistently with scanText
    expect(scanText('custom_regex', '\\bSECRET\\b', '顧客SECRET情報').matched).toBe(true);
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by)
       VALUES ('ce-rule-jp-wb', ?, 'JP Word Boundary', 'custom_regex', '\\bSECRET\\b', 'escalate_confidential', 1, ?)`
    )
      .bind(TENANT_ID, OWNER_ID)
      .run();

    const forwardedRules: string[] = [];
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
        rules?: Array<{ ruleId: string }>;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 15,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: '顧客SECRET情報',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      for (const r of reqBody.rules ?? []) {
        forwardedRules.push(r.ruleId);
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const reqEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    const wbOutcome = await evaluateDlpRulesForFile(
      env.DB,
      TENANT_ID,
      { fileId: 'ce-file-1', fileName: 'spec.txt', excerpt: '顧客SECRET情報', actorId: OWNER_ID },
      { env: reqEnv, profile: 'required' }
    );
    expect(wbOutcome.matchedRuleIds).toContain('ce-rule-jp-wb');
    expect(wbOutcome.escalated).toBe(true);
    expect(forwardedRules).not.toContain('ce-rule-jp-wb');

    // Reset classification & delete word-boundary rule before testing clean delivery + ETag mutation guard
    await env.DB.batch([
      env.DB.prepare("UPDATE files SET classification = 'internal' WHERE id = 'ce-file-1'"),
      env.DB.prepare("DELETE FROM dlp_rules WHERE id = 'ce-rule-jp-wb'"),
    ]);

    // 2. Drive-like prefixes (e.g. `Q: report.txt`, `C: folder/sub.txt`) normalize safely before Rust /v1/zip
    const fakeZip = new TextEncoder().encode('PK\x03\x04colon-path-zip');
    const fakeZipSha = await sha256Hex(fakeZip);
    let sentArchivePaths: string[] = [];
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (_input, init) => {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as {
        entries?: Array<{ archivePath: string }>;
      };
      sentArchivePaths = (parsed.entries ?? []).map((e) => e.archivePath);
      return new Response(fakeZip, {
        status: 200,
        headers: {
          'content-type': 'application/zip',
          'x-content-sha256': fakeZipSha,
        },
      });
    });

    const colonZipRes = await buildZipArchiveWithAdapter(
      {
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_ZIP_MODE: 'required',
      },
      {
        tenantId: TENANT_ID,
        operationId: 'zip-colon-prefix',
        maxTotalBytes: 1024 * 1024,
        entries: [
          { path: 'Q: report.txt', data: new TextEncoder().encode('ok') },
          { path: 'C: folder/sub.txt', data: new TextEncoder().encode('ok') },
        ],
      }
    );
    expect(colonZipRes.usedEngine).toBe(true);
    expect(sentArchivePaths).toEqual(['Q_ report.txt', 'C_ folder/sub.txt']);

    // 3. Required-profile URLs bind to inspected ETag and fail closed (409, 0 bytes) if R2 object mutates before fetch
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'Normal internal specification text',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    try {
      const downloadUrlRes = await app.fetch(
        new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=download', {
          headers: authHeaders(VIEWER_ID),
        }),
        reqEnv
      );
      expect(downloadUrlRes.status).toBe(200);
      const { url: downloadUrl } = (await downloadUrlRes.json()) as { url: string };
      expect(downloadUrl).toContain('etag=');

      const previewUrlRes = await app.fetch(
        new Request('http://127.0.0.1:8787/api/files/ce-file-1/content-url?intent=preview', {
          headers: authHeaders(VIEWER_ID),
        }),
        reqEnv
      );
      expect(previewUrlRes.status).toBe(200);
      const { url: previewUrl } = (await previewUrlRes.json()) as { url: string };
      expect(previewUrl).toContain('etag=');

      const adminInspectRes = await inspectAdminContentFile(
        reqEnv,
        {
          id: OWNER_ID,
          tenantId: TENANT_ID,
          email: 'ce-owner@ce.example.com',
          displayName: 'CE Owner',
          role: 'sys_admin',
          userType: 'member',
          ipAddress: '127.0.0.1',
        },
        'ce-file-1',
        'verify preview stream etag binding'
      );
      expect(adminInspectRes.url).toContain('/api/storage/preview-stream');

      // Fetching download URL before object mutation succeeds with inspected content
      const validFetch = await app.fetch(
        new Request(`http://127.0.0.1:8787${downloadUrl}`),
        reqEnv
      );
      expect(validFetch.status).toBe(200);
      expect(await validFetch.text()).toBe('Normal internal specification text');

      // Mutate R2 object after inspection (simulating stale PUT URL overwrite)
      await env.BUCKET.put(
        `tenants/${TENANT_ID}/ce/sample.txt`,
        new TextEncoder().encode('MUTATED UNINSPECTED 4111-1111-1111-1111 PAYLOAD')
      );

      const staleDownloadFetch = await app.fetch(
        new Request(`http://127.0.0.1:8787${downloadUrl}`),
        reqEnv
      );
      expect(staleDownloadFetch.status).toBe(409);
      const staleDlBody = (await staleDownloadFetch.json()) as { code?: string };
      expect(staleDlBody.code).toBe('OBJECT_MODIFIED_AFTER_INSPECTION');

      const stalePreviewProxyFetch = await app.fetch(
        new Request(`http://127.0.0.1:8787${previewUrl}`),
        reqEnv
      );
      expect(stalePreviewProxyFetch.status).toBe(409);
      const stalePvProxyBody = (await stalePreviewProxyFetch.json()) as { code?: string };
      expect(stalePvProxyBody.code).toBe('OBJECT_MODIFIED_AFTER_INSPECTION');

      const stalePreviewStreamFetch = await app.fetch(
        new Request(`http://127.0.0.1:8787${adminInspectRes.url}`),
        reqEnv
      );
      expect(stalePreviewStreamFetch.status).toBe(409);
      const stalePvStreamBody = (await stalePreviewStreamFetch.json()) as { code?: string };
      expect(stalePvStreamBody.code).toBe('OBJECT_MODIFIED_AFTER_INSPECTION');
    } finally {
      await env.BUCKET.put(
        `tenants/${TENANT_ID}/ce/sample.txt`,
        new TextEncoder().encode('Normal internal specification text')
      );
    }
  });

  it('PR #10 regression: WOPI GetFile and session creation enforce required DLP inspection', async () => {
    // 1. Session creation rejects uninspectable image/png under required DLP
    let engineCalled = false;
    setContentEngineFetchForTests(async () => {
      engineCalled = true;
      return new Response('{}', { status: 500 });
    });

    const wopiRequiredEnv = buildTestEnv({
      WOPI_TOKEN_SECRET: 'ce-adapter-wopi-token-secret-32b',
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    const binSessionRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-bin/wopi-session', {
        method: 'POST',
        headers: authHeaders(VIEWER_ID),
      }),
      wopiRequiredEnv
    );
    expect(binSessionRes.status).toBe(422);
    expect(((await binSessionRes.json()) as { code?: string }).code).toBe('UNSUPPORTED_FORMAT');
    expect(engineCalled).toBe(false);

    // 2. Session creation succeeds when inspectable & clean, then GetFile fails closed 503 if engine goes down
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'Normal internal specification text',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });
    const txtSessionRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/wopi-session', {
        method: 'POST',
        headers: authHeaders(VIEWER_ID),
      }),
      wopiRequiredEnv
    );
    expect(txtSessionRes.status).toBe(201);
    const { accessToken } = (await txtSessionRes.json()) as { accessToken: string };

    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async () => {
      throw new Error('engine unreachable during WOPI read');
    });
    const wopiDownRes = await app.fetch(
      new Request(
        `http://127.0.0.1:8787/wopi/files/ce-file-1/contents?access_token=${encodeURIComponent(accessToken)}`
      ),
      wopiRequiredEnv
    );
    expect(wopiDownRes.status).toBe(503);
    expect(((await wopiDownRes.json()) as { code?: string }).code).toBe('UNAVAILABLE');

    // 3. Clean extract + DLP scan allows WOPI GetFile and streams exact inspected bytes
    resetContentEngineClientsForTests();
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 34,
            truncated: false,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: 'Normal internal specification text',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'required',
          outcome: 'allow',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: false,
          findings: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const wopiOkRes = await app.fetch(
      new Request(
        `http://127.0.0.1:8787/wopi/files/ce-file-1/contents?access_token=${encodeURIComponent(accessToken)}`
      ),
      wopiRequiredEnv
    );
    expect(wopiOkRes.status).toBe(200);
    expect(await wopiOkRes.text()).toBe('Normal internal specification text');
  });

  it('PR #10 regression (4949282862): compatibility fallback scans full non-truncated text past 1,000,000 chars', async () => {
    const tailText = `a.txt\n${'x'.repeat(999_993)} SECRET`;
    expect(tailText.length).toBeGreaterThan(1_000_000);
    expect(scanLegacyCustomPattern('\\bSECRET\\b', tailText)).toBe(1);

    const ruleId = 'ce-rule-long-tail-word-boundary';
    const nowIso = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by, created_at, updated_at)
       VALUES (?, ?, 'Tail Word Boundary Rule', 'custom_regex', '\\bSECRET\\b', 'escalate_confidential', 1, ?, ?, ?)`
    )
      .bind(ruleId, TENANT_ID, OWNER_ID, nowIso, nowIso)
      .run();

    try {
      const longExcerpt = `${'x'.repeat(999_993)} SECRET`;
      setContentEngineFetchForTests(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
          text?: string;
          rules?: unknown[];
        };
        if (url.endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              extractor: 'plain_text',
              charCount: longExcerpt.length,
              truncated: false,
              inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
              excerpt: longExcerpt,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        // JS ASCII \b rule is routed to scanLegacyCustomPattern, so engine receives 0 rules here
        expect(reqBody.rules).toHaveLength(0);
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: await sha256Utf8(reqBody.text ?? ''),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      });

      const reqEnv = buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      });
      const result = await inspectBufferedDeliveryContentWithDlp({
        env: reqEnv,
        tenantId: TENANT_ID,
        actor: { id: OWNER_ID, email: 'ce-owner@ce.example.com', ipAddress: '127.0.0.1' },
        fileId: 'ce-file-1',
        intent: 'download',
        fileName: 'a.txt',
        contentType: 'text/plain',
        classification: 'internal',
        profile: 'required',
        nowIso,
        bytes: new TextEncoder().encode(longExcerpt),
        knownByteLength: longExcerpt.length,
      });

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.classification).toBe('confidential');
      }
    } finally {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM dlp_rules WHERE tenant_id = ? AND id = ?').bind(TENANT_ID, ruleId),
        env.DB.prepare("UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'").bind(TENANT_ID),
      ]);
    }
  });

  it('PR #10 regression (4949282874): WOPI CheckFileInfo and GetFile reflect post-DLP confidentiality escalation', async () => {
    const wopiRequiredEnv = buildTestEnv({
      WOPI_TOKEN_SECRET: 'ce-adapter-wopi-token-secret-32b',
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'required',
    });

    try {
      // Create WOPI session while initial inspect is clean
      setContentEngineFetchForTests(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
          text?: string;
        };
        if (url.endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              extractor: 'plain_text',
              charCount: 34,
              truncated: false,
              inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
              excerpt: 'Normal internal specification text',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: await sha256Utf8(reqBody.text ?? ''),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      });

      const sessionRes = await app.fetch(
        new Request('http://127.0.0.1:8787/api/files/ce-file-1/wopi-session', {
          method: 'POST',
          headers: authHeaders(OWNER_ID),
        }),
        wopiRequiredEnv
      );
      expect(sessionRes.status).toBe(201);
      const { accessToken } = (await sessionRes.json()) as { accessToken: string };

      // Subsequent scan escalates the internal file to confidential
      resetContentEngineClientsForTests();
      setContentEngineFetchForTests(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
          text?: string;
        };
        if (url.endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              extractor: 'plain_text',
              charCount: 34,
              truncated: false,
              inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
              excerpt: 'Normal internal specification text',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            profile: 'required',
            outcome: 'escalate',
            inputSha256: await sha256Utf8(reqBody.text ?? ''),
            matched: true,
            findings: [
              {
                ruleId: 'dlp-escalation-test',
                ruleName: 'Escalation Test',
                patternType: 'custom_regex',
                action: 'escalate_confidential',
                matchCount: 1,
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      });

      // 1. CheckFileInfo applies post-DLP confidential restrictions immediately
      const checkInfoRes = await app.fetch(
        new Request(
          `http://127.0.0.1:8787/wopi/files/ce-file-1?access_token=${encodeURIComponent(accessToken)}`
        ),
        wopiRequiredEnv
      );
      expect(checkInfoRes.status).toBe(200);
      const info = (await checkInfoRes.json()) as {
        DisablePrint?: boolean;
        DisableExport?: boolean;
        DisableCopy?: boolean;
        HidePrintOption?: boolean;
        HideSaveOption?: boolean;
        HideExportOption?: boolean;
        WatermarkText?: string;
      };
      expect(info.DisablePrint).toBe(true);
      expect(info.DisableExport).toBe(true);
      expect(info.DisableCopy).toBe(true);
      expect(info.HidePrintOption).toBe(true);
      expect(info.HideSaveOption).toBe(true);
      expect(info.HideExportOption).toBe(true);
      expect(info.WatermarkText).toContain('ce-owner@ce.example.com');

      // 2. If a non-confidential session calls GetFile directly and escalates during GetFile, reject 409 before streaming bytes
      await env.DB.prepare(
        "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .run();

      const getFileEscalatedRes = await app.fetch(
        new Request(
          `http://127.0.0.1:8787/wopi/files/ce-file-1/contents?access_token=${encodeURIComponent(accessToken)}`
        ),
        wopiRequiredEnv
      );
      expect(getFileEscalatedRes.status).toBe(409);
      const escalatedBody = (await getFileEscalatedRes.json()) as { code?: string };
      expect(escalatedBody.code).toBe('WOPI_CLASSIFICATION_CHANGED');

      const escalatedRow = await env.DB.prepare(
        "SELECT classification FROM files WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .first<{ classification: string }>();
      expect(escalatedRow?.classification).toBe('confidential');

      // 3. Re-running CheckFileInfo & GetFile now succeeds in confidential restricted mode
      const restrictedInfoRes = await app.fetch(
        new Request(
          `http://127.0.0.1:8787/wopi/files/ce-file-1?access_token=${encodeURIComponent(accessToken)}`
        ),
        wopiRequiredEnv
      );
      expect(restrictedInfoRes.status).toBe(200);
      expect(((await restrictedInfoRes.json()) as { DisablePrint?: boolean }).DisablePrint).toBe(true);

      const restrictedGetRes = await app.fetch(
        new Request(
          `http://127.0.0.1:8787/wopi/files/ce-file-1/contents?access_token=${encodeURIComponent(accessToken)}`
        ),
        wopiRequiredEnv
      );
      expect(restrictedGetRes.status).toBe(200);
      expect(await restrictedGetRes.text()).toBe('Normal internal specification text');
    } finally {
      await env.DB.prepare(
        "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .run();
    }
  });

  it('PR #10 regression (4949282890): advisory WOPI GetFile checks head size first and streams oversized files without arrayBuffer()', async () => {
    const advisoryEnv = buildTestEnv({
      WOPI_TOKEN_SECRET: 'ce-adapter-wopi-token-secret-32b',
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'advisory',
    });

    const sessionRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/ce-file-1/wopi-session', {
        method: 'POST',
        headers: authHeaders(VIEWER_ID),
      }),
      buildTestEnv({
        WOPI_TOKEN_SECRET: 'ce-adapter-wopi-token-secret-32b',
        CONTENT_ENGINE_DLP_PROFILE: 'not-required',
      })
    );
    expect(sessionRes.status).toBe(201);
    const { accessToken } = (await sessionRes.json()) as { accessToken: string };

    const oversizedBytes = 20 * 1024 * 1024 + 1;
    const fakeBucket = {
      head: async () => ({ size: oversizedBytes, etag: 'oversized-wopi-etag' }),
      get: async () => ({
        size: oversizedBytes,
        etag: 'oversized-wopi-etag',
        body: new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('streamed-oversized-content'));
            controller.close();
          },
        }),
        arrayBuffer: async () => {
          throw new Error('arrayBuffer must not be called for >20MiB advisory WOPI read');
        },
      }),
    } as unknown as R2Bucket;

    const streamingAdvisoryEnv: OidcEnv = {
      ...advisoryEnv,
      BUCKET: fakeBucket,
    };

    const getRes = await app.fetch(
      new Request(
        `http://127.0.0.1:8787/wopi/files/ce-file-1/contents?access_token=${encodeURIComponent(accessToken)}`
      ),
      streamingAdvisoryEnv
    );
    expect(getRes.status).toBe(200);
    expect(await getRes.text()).toBe('streamed-oversized-content');

    const wopiAudit = await env.DB.prepare(
      "SELECT metadata_json FROM audit_logs WHERE tenant_id = ? AND action = 'wopi.read' AND target_id = 'ce-file-1' ORDER BY created_at DESC LIMIT 1"
    )
      .bind(TENANT_ID)
      .first<{ metadata_json: string }>();
    expect(wopiAudit?.metadata_json).toContain('"dlpDegraded":true');
    expect(wopiAudit?.metadata_json).toContain('LIMIT_EXCEEDED');
  });

  it('PR #10 regression (4949452918): preserves UTF-16 custom regex matching on supplementary Unicode text', async () => {
    expect(scanText('custom_regex', 'S..CRET', 'S😀CRET')).toEqual({
      matched: true,
      matchCount: 1,
    });

    const ruleSpec = {
      ruleId: 'ce-rule-utf16-surrogate',
      ruleName: 'UTF-16 Surrogate Pattern',
      patternType: 'custom_regex' as const,
      customPattern: 'S..CRET',
      action: 'escalate_confidential' as const,
    };

    const bmpPartition = partitionDlpRulesForEngine([ruleSpec], 'a.txt\nS12CRET');
    expect(bmpPartition.engineRules.map((r) => r.ruleId)).toEqual(['ce-rule-utf16-surrogate']);
    expect(bmpPartition.legacyZeroLengthRules).toHaveLength(0);

    const astralPartition = partitionDlpRulesForEngine([ruleSpec], 'a.txt\nS😀CRET');
    expect(astralPartition.engineRules).toHaveLength(0);
    expect(astralPartition.legacyZeroLengthRules.map((r) => r.ruleId)).toEqual([
      'ce-rule-utf16-surrogate',
    ]);

    const nowIso = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by, created_at, updated_at)
       VALUES (?, ?, 'UTF-16 Surrogate Pattern', 'custom_regex', 'S..CRET', 'escalate_confidential', 1, ?, ?, ?)`
    )
      .bind(ruleSpec.ruleId, TENANT_ID, OWNER_ID, nowIso, nowIso)
      .run();

    try {
      setContentEngineFetchForTests(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
          text?: string;
          rules?: unknown[];
        };
        if (url.endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              extractor: 'plain_text',
              charCount: 8,
              truncated: false,
              inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
              excerpt: 'S😀CRET',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        // Routed to JS UTF-16 compat evaluator because the extracted text contains surrogate pairs
        expect(reqBody.rules).toHaveLength(0);
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: await sha256Utf8(reqBody.text ?? ''),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      });

      const reqEnv = buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      });

      const deliveryResult = await inspectBufferedDeliveryContentWithDlp({
        env: reqEnv,
        tenantId: TENANT_ID,
        actor: { id: OWNER_ID, email: 'ce-owner@ce.example.com', ipAddress: '127.0.0.1' },
        fileId: 'ce-file-1',
        intent: 'download',
        fileName: 'a.txt',
        contentType: 'text/plain',
        classification: 'internal',
        profile: 'required',
        nowIso,
        bytes: new TextEncoder().encode('S😀CRET'),
        knownByteLength: 9,
      });
      expect(deliveryResult.ok).toBe(true);
      if (deliveryResult.ok) {
        expect(deliveryResult.classification).toBe('confidential');
      }

      await env.DB.prepare(
        "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .run();

      const evalResult = await evaluateDlpRulesForFile(
        env.DB,
        TENANT_ID,
        {
          fileId: 'ce-file-1',
          fileName: 'a.txt',
          excerpt: 'S😀CRET',
          actorId: OWNER_ID,
        },
        { env: reqEnv, profile: 'required', classification: 'internal' }
      );
      expect(evalResult.matchedRuleIds).toContain(ruleSpec.ruleId);
      expect(evalResult.escalated).toBe(true);
    } finally {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM dlp_rules WHERE tenant_id = ? AND id = ?').bind(
          TENANT_ID,
          ruleSpec.ruleId
        ),
        env.DB.prepare(
          "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
        ).bind(TENANT_ID),
      ]);
    }
  });

  it('PR #10 regression (4953405998): routes JS-only escapes and dialect differences through compatibility evaluator without failing Rust scan', async () => {
    expect(scanText('custom_regex', '\\qSECRET', 'qSECRET')).toEqual({
      matched: true,
      matchCount: 1,
    });

    const partition = partitionDlpRulesForEngine(
      [
        {
          ruleId: 'js-escape-q',
          ruleName: 'JS Escape q',
          patternType: 'custom_regex',
          customPattern: '\\qSECRET',
          action: 'escalate_confidential',
        },
        {
          ruleId: 'nested-class',
          ruleName: 'Nested Class',
          patternType: 'custom_regex',
          customPattern: '[a[b]]',
          action: 'alert',
        },
        {
          ruleId: 'huge-quantifier',
          ruleName: 'Huge Quantifier',
          patternType: 'custom_regex',
          customPattern: 'a{100000}',
          action: 'alert',
        },
        {
          ruleId: 'js-named-group',
          ruleName: 'JS Named Group',
          patternType: 'custom_regex',
          customPattern: '(?<tag>SECRET)',
          action: 'alert',
        },
        {
          ruleId: 'rust-ok-token',
          ruleName: 'Rust Compatible Token',
          patternType: 'custom_regex',
          customPattern: 'TOK-[0-9]{6}',
          action: 'alert',
        },
        {
          ruleId: 'rust-ok-group',
          ruleName: 'Rust Compatible Group',
          patternType: 'custom_regex',
          customPattern: '(?:CONFIDENTIAL|SECRET)-[A-Z]{2,8}',
          action: 'alert',
        },
      ],
      'a.txt\nqSECRET TOK-123456'
    );
    expect(partition.engineRules.map((r) => r.ruleId)).toEqual([
      'rust-ok-token',
      'rust-ok-group',
    ]);
    expect(partition.legacyZeroLengthRules.map((r) => r.ruleId)).toEqual([
      'js-escape-q',
      'nested-class',
      'huge-quantifier',
      'js-named-group',
    ]);

    const ruleId = 'ce-rule-js-identity-escape';
    const nowIso = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by, created_at, updated_at)
       VALUES (?, ?, 'JS Identity Escape', 'custom_regex', '\\qSECRET', 'escalate_confidential', 1, ?, ?, ?)`
    )
      .bind(ruleId, TENANT_ID, OWNER_ID, nowIso, nowIso)
      .run();

    try {
      setContentEngineFetchForTests(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          operationId?: string;
          payloadBase64?: string;
          text?: string;
          rules?: unknown[];
        };
        if (url.endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              extractor: 'plain_text',
              charCount: 7,
              truncated: false,
              inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
              excerpt: 'qSECRET',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        // Routed to JS compat evaluator because `\q` is a JS-only Annex B escape
        expect(reqBody.rules).toHaveLength(0);
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: await sha256Utf8(reqBody.text ?? ''),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      });

      const reqEnv = buildTestEnv({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
        CONTENT_ENGINE_DLP_PROFILE: 'required',
      });

      const deliveryResult = await inspectBufferedDeliveryContentWithDlp({
        env: reqEnv,
        tenantId: TENANT_ID,
        actor: { id: OWNER_ID, email: 'ce-owner@ce.example.com', ipAddress: '127.0.0.1' },
        fileId: 'ce-file-1',
        intent: 'download',
        fileName: 'a.txt',
        contentType: 'text/plain',
        classification: 'internal',
        profile: 'required',
        nowIso,
        bytes: new TextEncoder().encode('qSECRET'),
        knownByteLength: 7,
      });
      expect(deliveryResult.ok).toBe(true);
      if (deliveryResult.ok) {
        expect(deliveryResult.classification).toBe('confidential');
      }

      await env.DB.prepare(
        "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .run();

      const evalResult = await evaluateDlpRulesForFile(
        env.DB,
        TENANT_ID,
        {
          fileId: 'ce-file-1',
          fileName: 'a.txt',
          excerpt: 'qSECRET',
          actorId: OWNER_ID,
        },
        { env: reqEnv, profile: 'required', classification: 'internal' }
      );
      expect(evalResult.matchedRuleIds).toContain(ruleId);
      expect(evalResult.escalated).toBe(true);
    } finally {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM dlp_rules WHERE tenant_id = ? AND id = ?').bind(
          TENANT_ID,
          ruleId
        ),
        env.DB.prepare(
          "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
        ).bind(TENANT_ID),
      ]);
    }
  });

  it('PR #10 regression (4953807892): aligns .env, .rs, SVG/CSV/JS/TS MIME, and legacy .doc/.xls/.ppt extraction support with Rust extractor', () => {
    expect(canContentEngineExtract('application/octet-stream', '.env')).toBe(true);
    expect(canContentEngineExtract('application/octet-stream', 'prod.env')).toBe(true);
    expect(canContentEngineExtract('application/octet-stream', 'main.rs')).toBe(true);
    expect(canContentEngineExtract('image/svg+xml', 'diagram')).toBe(true);
    expect(canContentEngineExtract('application/csv', 'export')).toBe(true);
    expect(canContentEngineExtract('application/javascript', 'bundle')).toBe(true);
    expect(canContentEngineExtract('application/typescript', 'module')).toBe(true);
    expect(canContentEngineExtract('text/plain', 'legacy.doc')).toBe(false);
    expect(canContentEngineExtract('text/plain', 'legacy.xls')).toBe(false);
    expect(canContentEngineExtract('text/plain', 'legacy.ppt')).toBe(false);
  });

  it('Phase 1 hardening (H-1): rejects nested-paren and adjacent polynomial ReDoS patterns while preserving safe and small bounded patterns', () => {
    for (const dangerous of [
      '(a+)+$',
      '((a+))+',
      '((a|aa))+',
      '(.*)*x',
      '(a+){2}',
      '(a{1,3})+',
      '(a?)+',
      '\\w+\\w+\\w+\\w+!',
      '\\d+\\d+\\d+X',
      'a+a+b',
      'a{0,50}a{0,50}b',
      'a{1,4}a{1,4}a{1,4}a{1,4}a{1,4}',
      '\\w+[0-9]{2,4}\\w+',
      '\\w+x?\\w+',
      '.*a.*b',
    ]) {
      expect(validateCustomPattern(dangerous), `expected ReDoS rejection for ${dangerous}`).not.toBeNull();
    }

    for (const safe of [
      'PROJ-\\d{4}',
      '\\bSECRET\\b',
      'S..CRET',
      'spec\\.txt',
      '\\qSECRET',
      'TOK-[0-9]{6}',
      'ID-[A-Z]{2,4}[0-9]{2,4}',
      '([A-Z]{2,4})([0-9]{2,4})',
      '[A-Z]{2,4}-[0-9]{2,4}-[A-Z]{2,4}-[0-9]{2,4}',
      '(?:CONFIDENTIAL|SECRET)-[A-Z]{2,8}',
      '[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}',
      'SECRET.*CONFIDENTIAL',
    ]) {
      expect(validateCustomPattern(safe), `expected valid pattern for ${safe}`).toBeNull();
    }

    expect(scanText('custom_regex', 'ID-[A-Z]{2,4}[0-9]{2,4}', 'Found ID-AB12 here')).toEqual({
      matched: true,
      matchCount: 1,
    });
    expect(() => scanLegacyCustomPattern('\\w+\\w+\\w+\\w+!', 'aaaa')).toThrowError(
      ContentEngineError
    );
    expect(() => scanText('custom_regex', '\\w+\\w+\\w+\\w+!', 'aaaa')).toThrowError(
      ContentEngineError
    );

    // Legacy DB rules containing ReDoS syntax must stay on Rust linear-time DFA, never JS V8 compat
    const partitioned = partitionDlpRulesForEngine(
      [
        {
          ruleId: 'bounded-adjacent',
          ruleName: 'Bounded Adjacent ID',
          patternType: 'custom_regex',
          customPattern: 'ID-[A-Z]{2,4}[0-9]{2,4}',
          action: 'alert',
        },
        {
          ruleId: 'legacy-poly-redos',
          ruleName: 'Legacy Poly ReDoS',
          patternType: 'custom_regex',
          customPattern: '\\w+\\w+\\w+\\w+!',
          action: 'alert',
        },
        {
          ruleId: 'legacy-nested-redos',
          ruleName: 'Legacy Nested ReDoS',
          patternType: 'custom_regex',
          customPattern: '((a+))+',
          action: 'alert',
        },
      ],
      'aaaaaaaaaaaaaaaaaaaa'
    );
    expect(partitioned.legacyZeroLengthRules).toHaveLength(0);
    expect(partitioned.engineRules.map((r) => r.ruleId)).toEqual([
      'bounded-adjacent',
      'legacy-poly-redos',
      'legacy-nested-redos',
    ]);
  });

  it('Phase 1 hardening (4954455839): legacy Edge evaluateDlpRulesForFile evaluates bounded adjacent rules and fails explicitly on unsafe stored rules', async () => {
    const legacyNoEngineEnv = buildTestEnv();
    const validBoundedRuleId = 'ce-rule-bounded-adjacent';
    const unsafeLegacyRuleId = 'ce-rule-unsafe-legacy';
    const unsafeRegex = '\\w+\\w+\\w+\\w+!';

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by)
         VALUES (?, ?, 'Bounded ID Rule', 'custom_regex', 'ID-[A-Z]{2,4}[0-9]{2,4}', 'escalate_confidential', 1, ?)`
      ).bind(validBoundedRuleId, TENANT_ID, OWNER_ID),
      env.DB.prepare("UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'").bind(
        TENANT_ID
      ),
    ]);

    try {
      // 1. Valid bounded adjacent pattern works on legacy Edge path without Content Engine
      const cleanBoundedEval = await evaluateDlpRulesForFile(
        env.DB,
        TENANT_ID,
        {
          fileId: 'ce-file-1',
          fileName: 'spec.txt',
          excerpt: 'Customer identifier ID-AB12 must escalate',
          actorId: OWNER_ID,
        },
        { env: legacyNoEngineEnv }
      );
      expect(cleanBoundedEval.matchedRuleIds).toEqual([validBoundedRuleId]);
      expect(cleanBoundedEval.escalated).toBe(true);

      // Reset classification before adding the unsafe stored legacy rule alongside the valid rule
      await env.DB.batch([
        env.DB.prepare("UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'").bind(
          TENANT_ID
        ),
        env.DB.prepare("DELETE FROM security_alerts WHERE tenant_id = ? AND target_id = 'ce-file-1'").bind(
          TENANT_ID
        ),
        env.DB.prepare(
          "DELETE FROM audit_logs WHERE tenant_id = ? AND target_id = 'ce-file-1' AND action = 'dlp.inspection_failed'"
        ).bind(TENANT_ID),
        env.DB.prepare(
          `INSERT INTO dlp_rules (id, tenant_id, name, pattern_type, custom_pattern, action, enabled, created_by)
           VALUES (?, ?, 'Legacy Unsafe Rule', 'custom_regex', ?, 'alert', 1, ?)`
        ).bind(unsafeLegacyRuleId, TENANT_ID, unsafeRegex, OWNER_ID),
      ]);

      // 2. Stored unsafe rule must fail explicitly (not return silent 0), audit dlp.inspection_failed,
      //    never leak the raw pattern, and still persist valid sibling rule matches.
      await expect(
        evaluateDlpRulesForFile(
          env.DB,
          TENANT_ID,
          {
            fileId: 'ce-file-1',
            fileName: 'spec.txt',
            excerpt: 'Customer identifier ID-AB12 with sibling unsafe rule',
            actorId: OWNER_ID,
          },
          { env: legacyNoEngineEnv }
        )
      ).rejects.toMatchObject({ code: 'INVALID_REQUEST', status: 400 });

      const failedAudit = await env.DB.prepare(
        `SELECT status, metadata_json FROM audit_logs
         WHERE tenant_id = ? AND target_id = 'ce-file-1' AND action = 'dlp.inspection_failed'
         ORDER BY created_at DESC LIMIT 1`
      )
        .bind(TENANT_ID)
        .first<{ status: string; metadata_json: string }>();
      expect(failedAudit).toBeTruthy();
      expect(failedAudit?.status).toBe('blocked');
      expect(failedAudit?.metadata_json).toContain(unsafeLegacyRuleId);
      expect(failedAudit?.metadata_json).toContain('unsafe_custom_pattern');
      expect(failedAudit?.metadata_json).not.toContain(unsafeRegex);

      const fileRow = await env.DB.prepare(
        "SELECT classification FROM files WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .first<{ classification: string }>();
      expect(fileRow?.classification).toBe('confidential');

      // 3. Queue consumer does not silently ack/skip when legacy Edge DLP fails on an unsafe stored rule
      const retryOutcome = await handleClassifyFile(
        {
          type: 'classify_file',
          tenantId: TENANT_ID,
          fileId: 'ce-file-unset',
          versionId: 'ce-fv-unset',
          r2ObjectKey: `tenants/${TENANT_ID}/ce/sample.txt`,
          mimeType: 'text/plain',
          fileName: 'pending.txt',
          extension: 'txt',
        },
        legacyNoEngineEnv
      );
      expect(retryOutcome).toBe('retry');
    } finally {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM dlp_rules WHERE tenant_id = ? AND id IN (?, ?)').bind(
          TENANT_ID,
          validBoundedRuleId,
          unsafeLegacyRuleId
        ),
        env.DB.prepare("UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'").bind(
          TENANT_ID
        ),
        env.DB.prepare("UPDATE files SET classification = 'unset' WHERE tenant_id = ? AND id = 'ce-file-unset'").bind(
          TENANT_ID
        ),
        env.DB.prepare("DELETE FROM security_alerts WHERE tenant_id = ? AND target_id IN ('ce-file-1', 'ce-file-unset')").bind(
          TENANT_ID
        ),
        env.DB.prepare("DELETE FROM audit_logs WHERE tenant_id = ? AND target_id IN ('ce-file-1', 'ce-file-unset')").bind(
          TENANT_ID
        ),
      ]);
    }
  });

  it('Phase 1 hardening (H-2): truncateUtf8ToMaxBytes preserves surrogate pairs and advisory mode scans 4 MiB prefix when oversized', async () => {
    const emojiStr = `A😀B😀C`;
    const bounded = truncateUtf8ToMaxBytes(emojiStr, 5); // "A" (1B) + "😀" (4B) = 5B
    expect(bounded.truncated).toBe(true);
    expect(bounded.text).toBe('A😀');
    expect(truncateUtf8ToMaxBytes(emojiStr, 6).text).toBe('A😀B');

    // >4 MiB UTF-8 excerpt under advisory is truncated to <=4 MiB and still scanned (catches tail/prefix match)
    const oversizeBody = `TOP_SECRET_PREFIX ${'あ'.repeat(1_500_000)}`; // ~4.5 MB UTF-8
    let scannedByteLen = 0;
    setContentEngineFetchForTests(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
        operationId?: string;
        payloadBase64?: string;
        text?: string;
      };
      if (url.endsWith('/v1/extract')) {
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: reqBody.operationId,
            extractor: 'plain_text',
            charCount: 1_000_000,
            truncated: true,
            inputSha256: await sha256Base64Payload(reqBody.payloadBase64 ?? ''),
            excerpt: oversizeBody.slice(0, 1_450_000), // still >4.3 MiB UTF-8
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      scannedByteLen = new TextEncoder().encode(reqBody.text ?? '').byteLength;
      return new Response(
        JSON.stringify({
          schemaVersion: 1,
          operationId: reqBody.operationId,
          profile: 'advisory',
          outcome: 'escalate',
          inputSha256: await sha256Utf8(reqBody.text ?? ''),
          matched: true,
          findings: [
            {
              ruleId: 'prefix-match',
              ruleName: 'Prefix Match',
              patternType: 'custom_regex',
              action: 'escalate_confidential',
              matchCount: 1,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    });

    const advisoryEnv = buildTestEnv({
      CONTENT_ENGINE_BASE_URL: ENGINE_URL,
      CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      CONTENT_ENGINE_DLP_PROFILE: 'advisory',
    });
    try {
      const result = await inspectBufferedDeliveryContentWithDlp({
        env: advisoryEnv,
        tenantId: TENANT_ID,
        actor: { id: OWNER_ID, email: 'ce-owner@ce.example.com', ipAddress: '127.0.0.1' },
        fileId: 'ce-file-1',
        intent: 'download',
        fileName: 'big-jp.txt',
        contentType: 'text/plain',
        classification: 'internal',
        profile: 'advisory',
        nowIso: new Date().toISOString(),
        bytes: new TextEncoder().encode('placeholder'),
        knownByteLength: 11,
      });
      expect(result.ok).toBe(true);
      expect(scannedByteLen).toBeGreaterThan(0);
      expect(scannedByteLen).toBeLessThanOrEqual(DLP_MAX_SCAN_UTF8_BYTES);
      if (result.ok) {
        expect(result.classification).toBe('confidential');
        expect(result.dlpDegraded).toBe(true);
        expect(result.dlpErrorCode).toBe('LIMIT_EXCEEDED');
      }
    } finally {
      await env.DB.prepare(
        "UPDATE files SET classification = 'internal' WHERE tenant_id = ? AND id = 'ce-file-1'"
      )
        .bind(TENANT_ID)
        .run();
    }
  });

  it('Phase 1 hardening (M-3): verifies extract/dlp inputSha256 mismatch fails closed and workspace-zip checks head.size before buffering', async () => {
    const client = new ContentEngineClient(
      parseContentEngineConfig({
        CONTENT_ENGINE_BASE_URL: ENGINE_URL,
        CONTENT_ENGINE_INTERNAL_TOKEN: ENGINE_TOKEN,
      })!,
      {
        fetchFn: async (input, init) => {
          const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          const reqBody = JSON.parse(String(init?.body ?? '{}')) as { operationId?: string };
          if (url.endsWith('/v1/extract')) {
            return new Response(
              JSON.stringify({
                schemaVersion: 1,
                operationId: reqBody.operationId,
                extractor: 'plain_text',
                charCount: 3,
                truncated: false,
                inputSha256: 'f'.repeat(64), // tampered digest
                excerpt: 'abc',
              }),
              { status: 200, headers: { 'content-type': 'application/json' } }
            );
          }
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: reqBody.operationId,
              profile: 'required',
              outcome: 'allow',
              inputSha256: 'e'.repeat(64), // tampered digest
              matched: false,
              findings: [],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        },
      }
    );

    await expect(
      client.extractText({
        tenantId: TENANT_ID,
        operationId: 'op-sha-extract',
        mimeType: 'text/plain',
        fileName: 'a.txt',
        maxOutputChars: 100,
        bytes: new TextEncoder().encode('abc'),
      })
    ).rejects.toMatchObject({ code: 'INVALID_RESPONSE', status: 502 });

    await expect(
      client.scanDlp({
        tenantId: TENANT_ID,
        operationId: 'op-sha-dlp',
        classification: 'internal',
        profile: 'required',
        text: 'abc',
        rules: [],
      })
    ).rejects.toMatchObject({ code: 'INVALID_RESPONSE', status: 502 });

    // Workspace ZIP must reject oversized R2 object via head.size without buffering via BUCKET.get()
    let getCalled = false;
    const oversizedR2ZipEnv = buildTestEnv({
      CONTENT_ENGINE_DLP_PROFILE: 'not-required',
      BUCKET: {
        head: async () => ({ size: 101 * 1024 * 1024, etag: 'too-big-zip-entry' }),
        get: async () => {
          getCalled = true;
          throw new Error('BUCKET.get must not be called when head.size exceeds MAX_ZIP_BYTES');
        },
      } as unknown as R2Bucket,
    });

    const zipRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/download-zip', {
        method: 'POST',
        headers: authHeaders(OWNER_ID),
        body: JSON.stringify({ items: [{ type: 'file', id: 'ce-file-1' }] }),
      }),
      oversizedR2ZipEnv
    );
    expect(zipRes.status).toBe(413);
    expect(((await zipRes.json()) as { code?: string }).code).toBe('ZIP_LIMIT_EXCEEDED');
    expect(getCalled).toBe(false);
  });
});
