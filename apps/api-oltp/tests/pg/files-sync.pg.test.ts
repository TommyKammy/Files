import { execFile, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { serve } from '@hono/node-server';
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
import { validateGovernanceActionPayload } from '../../src/domain/draflow-governance.js';
import { createApiToken } from '../../src/repositories/api-token-repository.js';
import type { OltpAuthUser } from '../../src/repositories/authorization-repository.js';
import { createFolder, moveFolderSubtree } from '../../src/repositories/folder-repository.js';
import { createSyncContentInspectorFromEnv } from '../../src/repositories/sync-content-inspector.js';
import { createFsSyncObjectStore } from '../../src/repositories/sync-object-store.js';
import {
  commitSyncUpload,
  downloadSyncChunk,
  getSyncBootstrap,
  getSyncDelta,
  initSyncUpload,
  uploadSyncChunk,
} from '../../src/repositories/sync-repository.js';

const execFileAsync = promisify(execFile);

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_sync';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;

const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
const DEFAULT_SYNC_BIN = path.join(REPO_ROOT, 'services/content-engine/target/debug/files-sync');
const SYNC_BIN = process.env.FILES_SYNC_BIN?.trim() || DEFAULT_SYNC_BIN;
const HAS_SYNC_BIN = fs.existsSync(SYNC_BIN);

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(buf: Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('failed to allocate port')));
        return;
      }
      const port = addr.port;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

async function waitForFile(filePath: string, timeoutMs = 8_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(filePath)) return;
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for file ${filePath}`);
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Phase 4 Issue 4.1: live Rust files-sync ↔ api-oltp ↔ PostgreSQL FORCE RLS E2E', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let storeDir: string;
  let syncDirA: string;
  let syncDirWatch: string;
  let serverUrl: string;
  let closeServer: () => Promise<void>;

  let tenantA: string;
  let tenantB: string;
  let userA: string;
  let userB: string;
  let rootFolderA: string;
  let seedFileId: string;
  let secretFileId: string;
  let seedBytes: Buffer;
  let secretBytes: Buffer;

  beforeAll(async () => {
    if (!HAS_SYNC_BIN) {
      if (process.env.REQUIRE_FILES_SYNC_E2E === '1') {
        throw new Error(
          `REQUIRE_FILES_SYNC_E2E=1 but compiled Rust files-sync binary was not found at ${SYNC_BIN}`
        );
      }
    }

    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool);
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));

    storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-sync-store-'));
    syncDirA = fs.mkdtempSync(path.join(os.tmpdir(), 'files-sync-client-a-'));
    syncDirWatch = fs.mkdtempSync(path.join(os.tmpdir(), 'files-sync-watch-'));
    const syncObjectStore = createFsSyncObjectStore(storeDir);

    tenantA = crypto.randomUUID();
    tenantB = crypto.randomUUID();
    userA = crypto.randomUUID();
    userB = crypto.randomUUID();
    seedFileId = crypto.randomUUID();
    secretFileId = crypto.randomUUID();

    // Multi-chunk seed file (~10 KiB with 4 KiB chunk size -> 3 chunks)
    seedBytes = Buffer.from(
      Array.from({ length: 4096 * 2 + 1777 }, (_, i) => (i * 13) % 251)
    );
    secretBytes = Buffer.from('confidential-revocation-test-content-123456', 'utf8');

    const seedKey = `${tenantA}/${seedFileId}/v1.bin`;
    const secretKey = `${tenantA}/${secretFileId}/v1.bin`;
    await syncObjectStore.putObject(seedKey, seedBytes);
    await syncObjectStore.putObject(secretKey, secretBytes);

    await adminPool.query(
      `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Sync Tenant A', $2), ($3, 'Sync Tenant B', $4)`,
      [tenantA, `sync-a-${tenantA.slice(0, 8)}`, tenantB, `sync-b-${tenantB.slice(0, 8)}`]
    );
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-a@example.test', 'Sync User A', 'sys_admin', 'member', 'active'),
              ($3, $4, 'sync-b@example.test', 'Sync User B', 'sys_admin', 'member', 'active')`,
      [userA, tenantA, userB, tenantB]
    );

    const folder = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      createFolder(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        parentId: null,
        name: 'SyncRoot',
      })
    );
    rootFolderA = folder.folderId;

    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'seed.bin', 'bin', 'application/octet-stream', $4, 'active', 'internal', 1, $5, $5),
              ($6, $2, $3, 'revoke-me.txt', 'txt', 'text/plain', $7, 'active', 'internal', 1, $5, $5)`,
      [seedFileId, tenantA, rootFolderA, seedBytes.length, userA, secretFileId, secretBytes.length]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, 1, $3, $4, $5, $6),
              ($1, $7, 1, $8, $9, $10, $6)`,
      [
        tenantA,
        seedFileId,
        seedKey,
        sha256Hex(seedBytes),
        seedBytes.length,
        userA,
        secretFileId,
        secretKey,
        sha256Hex(secretBytes),
        secretBytes.length,
      ]
    );
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.synced', '{}'::jsonb),
              ($1, 'file', $4, $3, 'file.synced', '{}'::jsonb)`,
      [tenantA, seedFileId, rootFolderA, secretFileId]
    );

    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore,
    });
    const port = await getFreePort();
    const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port });
    serverUrl = `http://127.0.0.1:${port}`;
    closeServer = () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
  });

  afterAll(async () => {
    if (closeServer) await closeServer().catch(() => undefined);
    if (dbHandle) await dbHandle.close().catch(() => undefined);
    if (adminPool) await adminPool.end().catch(() => undefined);
    for (const d of [storeDir, syncDirA, syncDirWatch]) {
      if (d) fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('enforces cross-tenant FORCE RLS on sync bootstrap and delta', async () => {
    const res = await fetch(`${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}`, {
      headers: {
        'X-Oltp-Tenant-Id': tenantB,
        'X-Oltp-User-Id': userB,
      },
    });
    expect([403, 404]).toContain(res.status);
  });

  it('serializes concurrent new-file commits at the same sync path into one success and one 409 conflict', async () => {
    const authHeaders = {
      'X-Oltp-Tenant-Id': tenantA,
      'X-Oltp-User-Id': userA,
      'Content-Type': 'application/json',
    };
    const payloadA = Buffer.from('concurrent-payload-alpha', 'utf8');
    const payloadB = Buffer.from('concurrent-payload-beta', 'utf8');
    const initBody = (bytes: Buffer) =>
      JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'race-create.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(bytes),
        totalSizeBytes: bytes.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      });

    const [initA, initB] = await Promise.all([
      fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
        method: 'POST',
        headers: authHeaders,
        body: initBody(payloadA),
      }),
      fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
        method: 'POST',
        headers: authHeaders,
        body: initBody(payloadB),
      }),
    ]);
    expect(initA.status).toBe(201);
    expect(initB.status).toBe(201);
    const { sessionId: sidA } = (await initA.json()) as { sessionId: string };
    const { sessionId: sidB } = (await initB.json()) as { sessionId: string };

    const [putA, putB] = await Promise.all([
      fetch(`${serverUrl}/v1/oltp/sync/uploads/${sidA}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Sha256': sha256Hex(payloadA),
        },
        body: payloadA,
      }),
      fetch(`${serverUrl}/v1/oltp/sync/uploads/${sidB}/chunks/0`, {
        method: 'PUT',
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Sha256': sha256Hex(payloadB),
        },
        body: payloadB,
      }),
    ]);
    expect(putA.status).toBe(200);
    expect(putB.status).toBe(200);

    const [comA, comB] = await Promise.all([
      fetch(`${serverUrl}/v1/oltp/sync/uploads/${sidA}/commit`, {
        method: 'POST',
        headers: authHeaders,
        body: '{}',
      }),
      fetch(`${serverUrl}/v1/oltp/sync/uploads/${sidB}/commit`, {
        method: 'POST',
        headers: authHeaders,
        body: '{}',
      }),
    ]);
    const statuses = [comA.status, comB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 409]);

    const rows = await adminPool.query(
      `SELECT id FROM files WHERE tenant_id = $1 AND folder_id = $2 AND name = 'race-create.txt' AND deleted_at IS NULL`,
      [tenantA, rootFolderA]
    );
    expect(rows.rows.length).toBe(1);
    // Clean up so subsequent live sync test sees only the seeded files.
    await adminPool.query(`DELETE FROM files WHERE id = $1`, [rows.rows[0].id]);
    await adminPool.query(
      `DELETE FROM sync_changes WHERE tenant_id = $1 AND entity_id = $2`,
      [tenantA, rows.rows[0].id]
    );
  });

  it('runs live files-sync bootstrap, no-op delta, parallel upload, conflict, revocation purge, and watch exit', async () => {
    if (!HAS_SYNC_BIN) {
      console.warn(`[files-sync.pg.test] skipping live binary test; missing ${SYNC_BIN}`);
      return;
    }

    const baseArgs = [
      '--server',
      serverUrl,
      '--folder-id',
      rootFolderA,
      '--tenant-id',
      tenantA,
      '--user-id',
      userA,
      '--chunk-size',
      '4096',
      '--concurrency',
      '4',
    ];

    // 1. Initial parallel multi-chunk bootstrap pull
    const { stdout: bootOut } = await execFileAsync(SYNC_BIN, [
      'sync',
      '--dir',
      syncDirA,
      ...baseArgs,
    ]);
    const bootSummary = JSON.parse(bootOut.trim()) as {
      mode: string;
      downloaded: number;
      uploaded: number;
    };
    expect(bootSummary.mode).toBe('bootstrap');
    expect(bootSummary.downloaded).toBe(2);
    expect(fs.readFileSync(path.join(syncDirA, 'seed.bin'))).toEqual(seedBytes);
    expect(fs.readFileSync(path.join(syncDirA, 'revoke-me.txt'))).toEqual(secretBytes);

    // 2. Unchanged no-op delta sync
    const { stdout: noopOut } = await execFileAsync(SYNC_BIN, [
      'sync',
      '--dir',
      syncDirA,
      ...baseArgs,
    ]);
    const noopSummary = JSON.parse(noopOut.trim()) as {
      mode: string;
      downloaded: number;
      uploaded: number;
    };
    expect(noopSummary.mode).toBe('delta');
    expect(noopSummary.downloaded).toBe(0);
    expect(noopSummary.uploaded).toBe(0);

    // 3. Local multi-chunk edit & upload -> verifies files.version, file_objects, sync_changes, Retraced outbox
    const updatedSeed = Buffer.from(
      Array.from({ length: 4096 * 2 + 512 }, (_, i) => (i * 17 + 5) % 251)
    );
    fs.writeFileSync(path.join(syncDirA, 'seed.bin'), updatedSeed);
    const { stdout: upOut } = await execFileAsync(SYNC_BIN, [
      'sync',
      '--dir',
      syncDirA,
      ...baseArgs,
    ]);
    const upSummary = JSON.parse(upOut.trim()) as { uploaded: number };
    expect(upSummary.uploaded).toBe(1);

    const fileCheck = await adminPool.query(
      `SELECT version FROM files WHERE tenant_id = $1 AND id = $2`,
      [tenantA, seedFileId]
    );
    expect(Number(fileCheck.rows[0]?.version)).toBe(2);
    const outboxCheck = await adminPool.query(
      `SELECT event_type, sink FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.uploaded'`,
      [tenantA]
    );
    expect(outboxCheck.rows.length).toBeGreaterThanOrEqual(1);
    expect(outboxCheck.rows[0]?.sink).toBe('retraced');

    // 4. Remote update + local edit -> preserves .conflict-<short8sha> and downloads canonical server file
    const serverV3 = Buffer.from('canonical-server-v3-content', 'utf8');
    const v3Key = `${tenantA}/${seedFileId}/v3.bin`;
    const store = createFsSyncObjectStore(storeDir);
    await store.putObject(v3Key, serverV3);
    await adminPool.query(
      `UPDATE files SET version = 3, size_bytes = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
      [tenantA, seedFileId, serverV3.length]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, 3, $3, $4, $5, $6)`,
      [tenantA, seedFileId, v3Key, sha256Hex(serverV3), serverV3.length, userA]
    );
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.synced', '{}'::jsonb)`,
      [tenantA, seedFileId, rootFolderA]
    );
    const localDiverged = Buffer.from('local-diverged-bytes', 'utf8');
    const short8 = sha256Hex(localDiverged).slice(0, 8);
    fs.writeFileSync(path.join(syncDirA, 'seed.bin'), localDiverged);

    const { stdout: confOut } = await execFileAsync(SYNC_BIN, [
      'sync',
      '--dir',
      syncDirA,
      ...baseArgs,
    ]);
    const confSummary = JSON.parse(confOut.trim()) as { conflicts: number };
    expect(confSummary.conflicts).toBe(1);
    expect(fs.readFileSync(path.join(syncDirA, 'seed.bin'))).toEqual(serverV3);
    expect(fs.readFileSync(path.join(syncDirA, `seed.conflict-${short8}.bin`))).toEqual(localDiverged);

    // 5. Quarantine / revocation purges local file immediately on next sync
    await adminPool.query(
      `INSERT INTO file_tags (tenant_id, file_id, tag, applied_by) VALUES ($1, $2, 'quarantined', $3)`,
      [tenantA, secretFileId, userA]
    );
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.quarantined', '{}'::jsonb)`,
      [tenantA, secretFileId, rootFolderA]
    );
    const { stdout: purgeOut } = await execFileAsync(SYNC_BIN, [
      'sync',
      '--dir',
      syncDirA,
      ...baseArgs,
    ]);
    const purgeSummary = JSON.parse(purgeOut.trim()) as { deletedLocal: number };
    expect(purgeSummary.deletedLocal).toBe(1);
    expect(fs.existsSync(path.join(syncDirA, 'revoke-me.txt'))).toBe(false);

    // 6. Live `files-sync watch` daemon syncs new local file, then exits non-zero when user is suspended
    const watchProc: ChildProcess = spawn(SYNC_BIN, [
      'watch',
      '--dir',
      syncDirWatch,
      '--poll-ms',
      '80',
      ...baseArgs,
    ]);
    const exitPromise = new Promise<number | null>((resolve) => {
      watchProc.once('exit', (code) => resolve(code));
    });
    try {
      await waitForFile(path.join(syncDirWatch, 'seed.bin'));
      fs.writeFileSync(path.join(syncDirWatch, 'from-watch.txt'), 'hello from watch daemon');

      const deadline = Date.now() + 8_000;
      let uploaded = false;
      while (Date.now() < deadline) {
        const q = await adminPool.query(
          `SELECT id FROM files WHERE tenant_id = $1 AND folder_id = $2 AND name = 'from-watch.txt' AND deleted_at IS NULL`,
          [tenantA, rootFolderA]
        );
        if (q.rows.length > 0) {
          uploaded = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(uploaded).toBe(true);

      // Suspend user -> watch must fail closed and exit non-zero (code 2)
      await adminPool.query(
        `UPDATE users SET status = 'suspended' WHERE tenant_id = $1 AND id = $2`,
        [tenantA, userA]
      );
      const exitCode = await Promise.race([
        exitPromise,
        new Promise<null>((_, reject) =>
          setTimeout(() => reject(new Error('watch did not exit after user suspend')), 6_000)
        ),
      ]);
      expect(exitCode).toBe(2);
    } finally {
      if (watchProc.exitCode === null) {
        watchProc.kill('SIGTERM');
      }
      await adminPool.query(
        `UPDATE users SET status = 'active' WHERE tenant_id = $1 AND id = $2`,
        [tenantA, userA]
      );
    }
  });

  it('fails closed on confidential files without inspector, enforces inspector verdict, and reclaims expired upload chunks', async () => {
    const confFileId = crypto.randomUUID();
    const confBytes = Buffer.from('confidential-sync-inspection-bytes', 'utf8');
    const confKey = `${tenantA}/${confFileId}/v1.bin`;
    const store = createFsSyncObjectStore(storeDir);
    await store.putObject(confKey, confBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'conf.txt', 'txt', 'text/plain', $4, 'active', 'confidential', 1, $5, $5)`,
      [confFileId, tenantA, rootFolderA, confBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, 1, $3, $4, $5, $6)`,
      [tenantA, confFileId, confKey, sha256Hex(confBytes), confBytes.length, userA]
    );

    const authHeaders = {
      'X-Oltp-Tenant-Id': tenantA,
      'X-Oltp-User-Id': userA,
      'Content-Type': 'application/json',
    };

    // 1. Without syncContentInspector configured, confidential file MUST fail closed with 503.
    const noInsp = await fetch(
      `${serverUrl}/v1/oltp/sync/files/${confFileId}/chunks?offset=0&length=${confBytes.length}`,
      { headers: authHeaders }
    );
    expect(noInsp.status).toBe(503);
    expect(((await noInsp.json()) as { code?: string }).code).toBe(
      'CONTENT_INSPECTION_UNAVAILABLE'
    );

    // 2. With syncContentInspector rejecting -> 403 DLP_BLOCKED; allowing -> 200 inspected bytes.
    const appBlock = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: store,
      syncContentInspector: {
        async inspect() {
          return { allowed: false, code: 'DLP_BLOCKED', message: 'blocked by policy' };
        },
      },
    });
    const blockedRes = await appBlock.fetch(
      new Request(
        `http://127.0.0.1/v1/oltp/sync/files/${confFileId}/chunks?offset=0&length=${confBytes.length}`,
        { headers: authHeaders }
      )
    );
    expect(blockedRes.status).toBe(403);
    expect(((await blockedRes.json()) as { code?: string }).code).toBe('DLP_BLOCKED');

    const appAllow = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: store,
      syncContentInspector: {
        async inspect() {
          return { allowed: true };
        },
      },
    });
    const allowRes = await appAllow.fetch(
      new Request(
        `http://127.0.0.1/v1/oltp/sync/files/${confFileId}/chunks?offset=0&length=${confBytes.length}`,
        { headers: authHeaders }
      )
    );
    expect(allowRes.status).toBe(200);
    expect(Buffer.from(await allowRes.arrayBuffer())).toEqual(confBytes);

    // 3. Abandoned/expired upload session chunks are reclaimed on the next upload init.
    const abandonedBytes = Buffer.from('abandoned-chunk-bytes', 'utf8');
    const initOld = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'abandoned.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(abandonedBytes),
        totalSizeBytes: abandonedBytes.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(initOld.status).toBe(201);
    const { sessionId: oldSid } = (await initOld.json()) as { sessionId: string };
    const putOld = await fetch(`${serverUrl}/v1/oltp/sync/uploads/${oldSid}/chunks/0`, {
      method: 'PUT',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userA,
        'Content-Type': 'application/octet-stream',
        'X-Chunk-Sha256': sha256Hex(abandonedBytes),
      },
      body: abandonedBytes,
    });
    expect(putOld.status).toBe(200);
    const chunkPath = path.join(storeDir, '_chunks', tenantA, oldSid, '0.part');
    expect(fs.existsSync(chunkPath)).toBe(true);

    // Backdate expiration and trigger next init.
    await adminPool.query(
      `UPDATE sync_upload_sessions SET expires_at = now() - interval '5 minutes' WHERE tenant_id = $1 AND id = $2`,
      [tenantA, oldSid]
    );
    const initNew = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'fresh.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(abandonedBytes),
        totalSizeBytes: abandonedBytes.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(initNew.status).toBe(201);

    const statusCheck = await adminPool.query(
      `SELECT status FROM sync_upload_sessions WHERE tenant_id = $1 AND id = $2`,
      [tenantA, oldSid]
    );
    expect(statusCheck.rows[0]?.status).toBe('aborted');
    expect(fs.existsSync(chunkPath)).toBe(false);

    // 4. Reusing syncDirA with a different principal must fail closed.
    if (HAS_SYNC_BIN) {
      const otherUser = crypto.randomUUID();
      await adminPool.query(
        `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES ($1, $2, 'sync-other@example.test', 'Sync Other', 'sys_admin', 'member', 'active')`,
        [otherUser, tenantA]
      );
      await expect(
        execFileAsync(SYNC_BIN, [
          'sync',
          '--dir',
          syncDirA,
          '--server',
          serverUrl,
          '--folder-id',
          rootFolderA,
          '--tenant-id',
          tenantA,
          '--user-id',
          otherUser,
          '--chunk-size',
          '4096',
          '--concurrency',
          '4',
        ])
      ).rejects.toThrow();
    }

    // 5. Upload-only folder role (`uploader`) must be rejected before upload init so local
    //    source files cannot be accepted into sync and later purged for lacking item.download.
    const uploaderUser = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-uploader@example.test', 'Sync Uploader', 'member', 'member', 'active')`,
      [uploaderUser, tenantA]
    );
    await adminPool.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES ($1, $2, 'folder', $3, 'user', $4, 'uploader', $5)`,
      [crypto.randomUUID(), tenantA, rootFolderA, uploaderUser, userA]
    );
    const upOnlyBytes = Buffer.from('upload-only-source-file', 'utf8');
    const upOnlyRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: {
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': uploaderUser,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'uploader-only.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(upOnlyBytes),
        totalSizeBytes: upOnlyBytes.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(upOnlyRes.status).toBe(403);

    // 6. Bootstrap pagination returns bounded pages with keyset cursor (`hasMore`, `nextCursor`).
    const page1Res = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=1`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(page1Res.status).toBe(200);
    const page1 = (await page1Res.json()) as {
      hasMore: boolean;
      nextCursor: string | null;
      entries: Array<{ fileId: string }>;
    };
    expect(page1.hasMore).toBe(true);
    expect(page1.nextCursor).toBeTruthy();

    const page2Res = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=1&afterId=${encodeURIComponent(page1.nextCursor!)}`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(page2Res.status).toBe(200);
    const page2 = (await page2Res.json()) as {
      entries: Array<{ fileId: string }>;
    };
    expect(
      page2.entries.every((e) => !page1.entries.some((p1) => p1.fileId === e.fileId))
    ).toBe(true);

    // 7. Sync download records audit_logs (`sync.download.allowed`) + Retraced outbox event
    //    (`sync.file.downloaded`), deduplicated across chunks of the same file version,
    //    and fails closed with 503 AUDIT_CAPACITY_HALT when backlog capacity is exceeded.
    const chunk1 = await fetch(
      `${serverUrl}/v1/oltp/sync/files/${seedFileId}/chunks?offset=0&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(chunk1.status).toBe(200);
    const dlAuditAfterChunk1 = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed'`,
      [tenantA]
    );
    const dlOutboxAfterChunk1 = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded'`,
      [tenantA]
    );
    expect(Number(dlAuditAfterChunk1.rows[0]?.cnt)).toBeGreaterThanOrEqual(1);
    expect(Number(dlOutboxAfterChunk1.rows[0]?.cnt)).toBeGreaterThanOrEqual(1);

    const chunk2 = await fetch(
      `${serverUrl}/v1/oltp/sync/files/${seedFileId}/chunks?offset=4&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(chunk2.status).toBe(200);
    const dlAuditAfterChunk2 = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM audit_logs WHERE tenant_id = $1 AND action = 'sync.download.allowed'`,
      [tenantA]
    );
    const dlOutboxAfterChunk2 = await adminPool.query(
      `SELECT COUNT(*)::int AS cnt FROM outbox_events WHERE tenant_id = $1 AND event_type = 'sync.file.downloaded'`,
      [tenantA]
    );
    // Deduped within 60s window for the same (tenant, actor, file, fileVersion).
    expect(Number(dlAuditAfterChunk2.rows[0]?.cnt)).toBe(
      Number(dlAuditAfterChunk1.rows[0]?.cnt)
    );
    expect(Number(dlOutboxAfterChunk2.rows[0]?.cnt)).toBe(
      Number(dlOutboxAfterChunk1.rows[0]?.cnt)
    );

    const haltApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: createFsSyncObjectStore(storeDir),
      auditCapacityPolicy: {
        maxPendingCount: 1,
        enforceWriteHalt: true,
      },
    });
    const haltRes = await haltApp.request(
      `/v1/oltp/sync/files/${seedFileId}/chunks?offset=0&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(haltRes.status).toBe(503);
    const haltBody = (await haltRes.json()) as { code?: string };
    expect(haltBody.code).toBe('AUDIT_CAPACITY_HALT');

    // 8. Uploads/changes in an unrelated private folder B in the same tenant MUST NOT be
    //    emitted as delete tombstones in folder A's delta feed, while in-scope deletions still are.
    const privateFolderB = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: null,
          name: 'PrivateFolderB',
        })
      )
    ).folderId;
    const privateFileId = crypto.randomUUID();
    const privateBytes = Buffer.from('private-folder-b-secret', 'utf8');
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'private.txt', 'txt', 'text/plain', $4, 'active', 'confidential', 1, $5, $5)`,
      [privateFileId, tenantA, privateFolderB, privateBytes.length, userA]
    );
    const deltaStartRes = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=10`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    const deltaStart = (await deltaStartRes.json()) as { currentSeq: number };
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.synced', '{}'::jsonb)`,
      [tenantA, privateFileId, privateFolderB]
    );
    const scopedMember = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-folder-a-member@example.test', 'Scoped Member', 'member', 'member', 'active')`,
      [scopedMember, tenantA]
    );
    await adminPool.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES ($1, $2, 'folder', $3, 'user', $4, 'viewer', $5)`,
      [crypto.randomUUID(), tenantA, rootFolderA, scopedMember, userA]
    );
    // Omitting authzEpoch on /delta must trigger resetRequired: true (no epoch bypass).
    const noEpochDeltaRes = await fetch(
      `${serverUrl}/v1/oltp/sync/delta?folderId=${rootFolderA}&sinceSeq=${deltaStart.currentSeq}`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': scopedMember,
        },
      }
    );
    expect(noEpochDeltaRes.status).toBe(200);
    expect(((await noEpochDeltaRes.json()) as { resetRequired: boolean }).resetRequired).toBe(true);

    const scopedBootRes = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=1`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': scopedMember,
        },
      }
    );
    expect(scopedBootRes.status).toBe(200);
    const scopedBoot = (await scopedBootRes.json()) as { authzEpoch: string };

    const scopedDeltaRes = await fetch(
      `${serverUrl}/v1/oltp/sync/delta?folderId=${rootFolderA}&sinceSeq=${deltaStart.currentSeq}&authzEpoch=${encodeURIComponent(scopedBoot.authzEpoch)}`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': scopedMember,
        },
      }
    );
    expect(scopedDeltaRes.status).toBe(200);
    const scopedDelta = (await scopedDeltaRes.json()) as {
      nextSeq: number;
      changes: Array<{ action: string; fileId: string }>;
    };
    expect(scopedDelta.nextSeq).toBeGreaterThan(deltaStart.currentSeq);
    expect(scopedDelta.changes.some((c) => c.fileId === privateFileId)).toBe(false);

    // An in-scope deletion in rootFolderA is still emitted as a delete tombstone.
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.deleted', '{}'::jsonb)`,
      [tenantA, crypto.randomUUID(), rootFolderA]
    );
    const deleteDeltaRes = await fetch(
      `${serverUrl}/v1/oltp/sync/delta?folderId=${rootFolderA}&sinceSeq=${scopedDelta.nextSeq}&authzEpoch=${encodeURIComponent(scopedBoot.authzEpoch)}`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': scopedMember,
        },
      }
    );
    expect(deleteDeltaRes.status).toBe(200);
    const deleteDelta = (await deleteDeltaRes.json()) as {
      changes: Array<{ action: string; fileId: string }>;
    };
    expect(deleteDelta.changes.some((c) => c.action === 'delete')).toBe(true);

    // 9. Native Nobita note targets (.nobita.json) and MIME type MUST be rejected from binary sync uploads.
    const noteFileId = crypto.randomUUID();
    const notePayload = Buffer.from('{"type":"doc","content":[]}', 'utf8');
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'meeting.nobita.json', 'json', 'application/vnd.files.nobita+json', $4, 'active', 'internal', 1, $5, $5)`,
      [noteFileId, tenantA, rootFolderA, notePayload.length, userA]
    );
    const noteOverwriteRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'meeting.nobita.json',
        mimeType: 'application/octet-stream',
        expectedVersion: '1',
        expectedSha256: sha256Hex(notePayload),
        totalSizeBytes: notePayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(noteOverwriteRes.status).toBe(409);
    const noteOverwriteBody = (await noteOverwriteRes.json()) as { code?: string };
    expect(noteOverwriteBody.code).toBe('NOTE_BINARY_SYNC_UNSUPPORTED');

    const noteMimeNewRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'spoofed.nobita.json',
        mimeType: 'application/vnd.files.nobita+json',
        expectedVersion: null,
        expectedSha256: sha256Hex(notePayload),
        totalSizeBytes: notePayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(noteMimeNewRes.status).toBe(409);
    const noteMimeNewBody = (await noteMimeNewRes.json()) as { code?: string };
    expect(noteMimeNewBody.code).toBe('NOTE_BINARY_SYNC_UNSUPPORTED');

    // 10. Moving a synced subfolder under a confidential parent raises file versions AND
    //     carries forward file_objects mappings so sync bootstrap still exposes the files.
    const confidentialParentId = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: rootFolderA,
          name: 'ConfidentialParent',
          classification: 'confidential',
        })
      )
    ).folderId;
    const internalChildId = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: rootFolderA,
          name: 'InternalChild',
          classification: 'internal',
        })
      )
    ).folderId;
    const escalatedFileId = crypto.randomUUID();
    const escalatedBytes = Buffer.from('moved-and-escalated-content', 'utf8');
    const escalatedKey = `${tenantA}/${escalatedFileId}/v1.bin`;
    await createFsSyncObjectStore(storeDir).putObject(escalatedKey, escalatedBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'moved.txt', 'txt', 'text/plain', $4, 'active', 'internal', 1, $5, $5)`,
      [escalatedFileId, tenantA, internalChildId, escalatedBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, 1, $3, $4, $5, $6)`,
      [tenantA, escalatedFileId, escalatedKey, sha256Hex(escalatedBytes), escalatedBytes.length, userA]
    );
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      moveFolderSubtree(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        folderId: internalChildId,
        targetParentId: confidentialParentId,
      })
    );
    const escalatedFileRow = await adminPool.query(
      `SELECT version, classification FROM files WHERE tenant_id = $1 AND id = $2`,
      [tenantA, escalatedFileId]
    );
    expect(Number(escalatedFileRow.rows[0]?.version)).toBe(2);
    expect(escalatedFileRow.rows[0]?.classification).toBe('confidential');
    const escalatedObjRow = await adminPool.query(
      `SELECT object_key FROM file_objects WHERE tenant_id = $1 AND file_id = $2 AND file_version = 2`,
      [tenantA, escalatedFileId]
    );
    expect(escalatedObjRow.rows[0]?.object_key).toBe(escalatedKey);

    const postMoveBootRes = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=50`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(postMoveBootRes.status).toBe(200);
    const postMoveBoot = (await postMoveBootRes.json()) as {
      entries: Array<{ fileId: string; version: string; relativePath: string }>;
    };
    const movedEntry = postMoveBoot.entries.find((e) => e.fileId === escalatedFileId);
    expect(movedEntry).toBeDefined();
    expect(movedEntry?.version).toBe('2');
    expect(movedEntry?.relativePath).toBe('ConfidentialParent/InternalChild/moved.txt');

    // 11. Accessible files beyond MAX_SYNC_PATH_DEPTH (16 segments, e.g. depth 17 within
    //     MAX_FOLDER_DEPTH=20) are reported in `unsupportedFileIds` instead of omitted as revoked.
    let deepParentId = rootFolderA;
    for (let depthIdx = 1; depthIdx <= 16; depthIdx += 1) {
      deepParentId = (
        await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
          createFolder(tx, {
            tenantId: tenantA,
            actorId: userA,
            actorEmail: 'sync-a@example.test',
            parentId: deepParentId,
            name: `d${depthIdx}`,
          })
        )
      ).folderId;
    }
    const deepFileId = crypto.randomUUID();
    const deepBytes = Buffer.from('too-deep-for-sync-but-accessible', 'utf8');
    const deepKey = `${tenantA}/${deepFileId}/v1.bin`;
    await createFsSyncObjectStore(storeDir).putObject(deepKey, deepBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'deep.txt', 'txt', 'text/plain', $4, 'active', 'internal', 1, $5, $5)`,
      [deepFileId, tenantA, deepParentId, deepBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, 1, $3, $4, $5, $6)`,
      [tenantA, deepFileId, deepKey, sha256Hex(deepBytes), deepBytes.length, userA]
    );
    const deepBootRes = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=100`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(deepBootRes.status).toBe(200);
    const deepBoot = (await deepBootRes.json()) as {
      entries: Array<{ fileId: string }>;
      unsupportedFileIds: string[];
    };
    expect(deepBoot.entries.some((e) => e.fileId === deepFileId)).toBe(false);
    expect(deepBoot.unsupportedFileIds).toContain(deepFileId);

    // 12. Required full-file DLP inspection is coalesced & reused across chunks of the same
    //     immutable object + policy, and invalidated immediately when DLP rules change.
    let inspectCalls = 0;
    const dlpApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: createFsSyncObjectStore(storeDir),
      syncContentInspector: {
        async inspect() {
          inspectCalls += 1;
          return { allowed: true };
        },
      },
    });
    const parallelChunks = await Promise.all(
      [0, 4, 8, 12].map((offset) =>
        dlpApp.request(
          `/v1/oltp/sync/files/${escalatedFileId}/chunks?offset=${offset}&length=4`,
          {
            headers: {
              'X-Oltp-Tenant-Id': tenantA,
              'X-Oltp-User-Id': userA,
            },
          }
        )
      )
    );
    for (const r of parallelChunks) {
      expect(r.status).toBe(200);
    }
    expect(inspectCalls).toBe(1);

    // Adding an active blocking DLP rule invalidates the policy hash immediately.
    const ruleId = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
       VALUES ($1, $2, 'Test Block Rule', 'NEVER_MATCH_TOKEN_XYZ', 'block', 'high', true, $3)`,
      [ruleId, tenantA, userA]
    );
    const afterRuleChange = await dlpApp.request(
      `/v1/oltp/sync/files/${escalatedFileId}/chunks?offset=0&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(afterRuleChange.status).toBe(200);
    expect(inspectCalls).toBe(2);
    await adminPool.query(`DELETE FROM dlp_rules WHERE id = $1`, [ruleId]);

    // 13. Startup Content Engine sync inspector adapter validates env config and enforces
    //     fail-closed /v1/dlp/scan verdicts end-to-end.
    expect(createSyncContentInspectorFromEnv({})).toBeUndefined();
    expect(() =>
      createSyncContentInspectorFromEnv({ CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790' })
    ).toThrow(/Partial content engine configuration/);
    const envInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          operationId: string;
          text: string;
        };
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: body.operationId,
            profile: 'required',
            outcome: body.text.includes('moved-and-escalated') ? 'blocked' : 'allow',
            inputSha256: sha256Hex(Buffer.from(body.text, 'utf8')),
            matched: body.text.includes('moved-and-escalated'),
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    );
    expect(envInspector).toBeDefined();
    const envInspectorApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: createFsSyncObjectStore(storeDir),
      syncContentInspector: envInspector,
    });
    const blockedByEnvInspector = await envInspectorApp.request(
      `/v1/oltp/sync/files/${escalatedFileId}/chunks?offset=0&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(blockedByEnvInspector.status).toBe(403);
    const blockedEnvBody = (await blockedByEnvInspector.json()) as { code?: string };
    expect(blockedEnvBody.code).toBe('DLP_BLOCKED');

    // 14. Content Engine sync inspector honors v1 limits: maxOutputChars <= 1_000_000 on
    //     /v1/extract (PDF) and <= 50 rules per /v1/dlp/scan batch (3 built-ins + 55 custom = 2 batches).
    const seenExtractMaxChars: number[] = [];
    const seenScanBatchSizes: number[] = [];
    const batchedInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async (url, init) => {
        const endpoint = String(url);
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          operationId: string;
          maxOutputChars?: number;
          payloadBase64?: string;
          text?: string;
          rules?: unknown[];
        };
        if (endpoint.endsWith('/v1/extract')) {
          seenExtractMaxChars.push(Number(body.maxOutputChars ?? 0));
          const raw = Buffer.from(body.payloadBase64 ?? '', 'base64');
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: body.operationId,
              extractor: 'pdf',
              charCount: 11,
              truncated: false,
              inputSha256: sha256Hex(raw),
              excerpt: 'clean-order',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        seenScanBatchSizes.push((body.rules ?? []).length);
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: body.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: sha256Hex(Buffer.from(body.text ?? '', 'utf8')),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    );
    const pdfVerdict = await batchedInspector!.inspect({
      tenantId: tenantA,
      fileId: escalatedFileId,
      fileVersion: '2',
      fileName: 'sample.pdf',
      mimeType: 'application/pdf',
      classification: 'confidential',
      bytes: Buffer.from('%PDF-1.4\n%%EOF\n', 'utf8'),
      dlpRules: Array.from({ length: 55 }, (_, idx) => ({
        id: `rule-${idx}`,
        name: `Rule ${idx}`,
        pattern: `TOKEN_${idx}`,
        action: 'block',
      })),
    });
    expect(pdfVerdict.allowed).toBe(true);
    expect(seenExtractMaxChars).toEqual([1_000_000]);
    expect(seenScanBatchSizes).toEqual([50, 8]);

    // 15. Case-different folder upload targeting existing `ConfidentialParent` returns explicit
    //     409 NAME_CONFLICT for authorized uploaders and 403 FORBIDDEN for viewers (no name oracle).
    const casePayload = Buffer.from('case-mismatch-upload', 'utf8');
    const caseConflictRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'confidentialparent/new.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(casePayload),
        totalSizeBytes: casePayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(caseConflictRes.status).toBe(409);
    const caseConflictBody = (await caseConflictRes.json()) as { code?: string; error?: string };
    expect(caseConflictBody.code).toBe('NAME_CONFLICT');
    expect(caseConflictBody.error).toContain('case-insensitive');

    const viewerCaseRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': scopedMember,
      },
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'confidentialparent/new.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(casePayload),
        totalSizeBytes: casePayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(viewerCaseRes.status).toBe(403);

    // 16. Unsupported formats (e.g. confidential PNG) and truncated/422 extractions return
    //     per-file 403 refusals so clients defer the single file without stalling the whole root,
    //     while genuine Content Engine outages still fail closed as 503.
    const pngFileId = crypto.randomUUID();
    const pngBytes = Buffer.from('\x89PNG\r\n\x1a\nfake-png', 'latin1');
    const pngSha = sha256Hex(pngBytes);
    const pngObjKey = `tenants/${tenantA}/files/${pngFileId}/v1`;
    await createFsSyncObjectStore(storeDir).putObject(pngObjKey, pngBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'secret-diagram.png', 'png', 'image/png', $4, 'active', 'confidential', 1, $5, $5)`,
      [pngFileId, tenantA, rootFolderA, pngBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, '1', $3, $4, $5, $6)`,
      [tenantA, pngFileId, pngObjKey, pngSha, pngBytes.length, userA]
    );
    const unsupportedPngRes = await envInspectorApp.request(
      `/v1/oltp/sync/files/${pngFileId}/chunks?offset=0&length=${pngBytes.length}`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(unsupportedPngRes.status).toBe(403);
    expect(((await unsupportedPngRes.json()) as { code?: string }).code).toBe(
      'DLP_UNSUPPORTED_FORMAT'
    );

    const truncatedInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          operationId: string;
          payloadBase64?: string;
        };
        const raw = Buffer.from(body.payloadBase64 ?? '', 'base64');
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: body.operationId,
            extractor: 'pdf',
            charCount: 1_000_000,
            truncated: true,
            inputSha256: sha256Hex(raw),
            excerpt: 'partial',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    );
    const truncVerdict = await truncatedInspector!.inspect({
      tenantId: tenantA,
      fileId: escalatedFileId,
      fileVersion: '2',
      fileName: 'huge.pdf',
      mimeType: 'application/pdf',
      classification: 'confidential',
      bytes: Buffer.from('%PDF-1.4\n%%EOF\n', 'utf8'),
      dlpRules: [],
    });
    expect(truncVerdict.allowed).toBe(false);
    expect(truncVerdict.code).toBe('DLP_INSPECTION_TRUNCATED');

    const outageInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async () => new Response('upstream error', { status: 500 })
    );
    const outageApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore: createFsSyncObjectStore(storeDir),
      syncContentInspector: outageInspector,
    });
    const outageRes = await outageApp.request(
      `/v1/oltp/sync/files/${escalatedFileId}/chunks?offset=0&length=4`,
      {
        headers: {
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
      }
    );
    expect(outageRes.status).toBe(503);
    expect(((await outageRes.json()) as { code?: string }).code).toBe(
      'CONTENT_INSPECTION_UNAVAILABLE'
    );

    // 17. `POST /v1/oltp/sync/uploads/init` forwards configured `auditCapacityPolicy` into
    //     intermediate `createFolder` calls so write-halt prevents creating new subfolders.
    const haltInitPayload = Buffer.from('halted-subfolder-upload', 'utf8');
    const haltInitRes = await haltApp.request('/v1/oltp/sync/uploads/init', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userA,
      },
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'HaltedIntermediateDir/file.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(haltInitPayload),
        totalSizeBytes: haltInitPayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(haltInitRes.status).toBe(503);
    expect(((await haltInitRes.json()) as { code?: string }).code).toBe('AUDIT_CAPACITY_HALT');
    const haltedDirRows = await adminPool.query(
      `SELECT id FROM folders WHERE tenant_id = $1 AND parent_id = $2 AND name = 'HaltedIntermediateDir' AND deleted_at IS NULL`,
      [tenantA, rootFolderA]
    );
    expect(haltedDirRows.rows).toHaveLength(0);

    // 18. Versioned uploads bind `expectedFileId` + `expectedVersion` so replacing a path with
    //     a different file ID at the same version (v1) returns 409 conflict both at init and at commit.
    const origId = crypto.randomUUID();
    const origBytes = Buffer.from('original-file-A', 'utf8');
    const origObjKey = `tenants/${tenantA}/files/${origId}/v1`;
    await createFsSyncObjectStore(storeDir).putObject(origObjKey, origBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'replaced-id-race.txt', 'txt', 'text/plain', $4, 'active', 'internal', 1, $5, $5)`,
      [origId, tenantA, rootFolderA, origBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, '1', $3, $4, $5, $6)`,
      [tenantA, origId, origObjKey, sha256Hex(origBytes), origBytes.length, userA]
    );
    // Rename origId away and insert a brand-new replacementId (also version 1!) at the same path.
    await adminPool.query(
      `UPDATE files SET name = 'moved-away-A.txt' WHERE tenant_id = $1 AND id = $2`,
      [tenantA, origId]
    );
    const replacementId = crypto.randomUUID();
    const replacementBytes = Buffer.from('replacement-file-B', 'utf8');
    const replacementObjKey = `tenants/${tenantA}/files/${replacementId}/v1`;
    await createFsSyncObjectStore(storeDir).putObject(replacementObjKey, replacementBytes);
    await adminPool.query(
      `INSERT INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, version, created_by, updated_by)
       VALUES ($1, $2, $3, 'replaced-id-race.txt', 'txt', 'text/plain', $4, 'active', 'internal', 1, $5, $5)`,
      [replacementId, tenantA, rootFolderA, replacementBytes.length, userA]
    );
    await adminPool.query(
      `INSERT INTO file_objects (tenant_id, file_id, file_version, object_key, content_sha256, size_bytes, created_by)
       VALUES ($1, $2, '1', $3, $4, $5, $6)`,
      [tenantA, replacementId, replacementObjKey, sha256Hex(replacementBytes), replacementBytes.length, userA]
    );
    const editedPayload = Buffer.from('edits-intended-for-A', 'utf8');
    const idMismatchInitRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'replaced-id-race.txt',
        mimeType: 'text/plain',
        expectedFileId: origId,
        expectedVersion: '1',
        expectedSha256: sha256Hex(editedPayload),
        totalSizeBytes: editedPayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(idMismatchInitRes.status).toBe(409);
    const idMismatchBody = (await idMismatchInitRes.json()) as {
      status?: string;
      fileId?: string;
      currentVersion?: string;
    };
    expect(idMismatchBody.status).toBe('conflict');
    expect(idMismatchBody.fileId).toBe(replacementId);
    expect(idMismatchBody.currentVersion).toBe('1');

    // Also verify mid-upload rename before commit returns 409 conflict rather than mutating the moved file.
    const validInitRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'replaced-id-race.txt',
        mimeType: 'text/plain',
        expectedFileId: replacementId,
        expectedVersion: '1',
        expectedSha256: sha256Hex(editedPayload),
        totalSizeBytes: editedPayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(validInitRes.status).toBe(201);
    const validInit = (await validInitRes.json()) as { sessionId: string };
    const chunkPutRes = await fetch(
      `${serverUrl}/v1/oltp/sync/uploads/${validInit.sessionId}/chunks/0`,
      {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Sha256': sha256Hex(editedPayload),
          'X-Oltp-Tenant-Id': tenantA,
          'X-Oltp-User-Id': userA,
        },
        body: editedPayload,
      }
    );
    expect(chunkPutRes.status).toBe(200);
    await adminPool.query(
      `UPDATE files SET name = 'renamed-mid-upload-B.txt' WHERE tenant_id = $1 AND id = $2`,
      [tenantA, replacementId]
    );
    const commitAfterRenameRes = await fetch(
      `${serverUrl}/v1/oltp/sync/uploads/${validInit.sessionId}/commit`,
      {
        method: 'POST',
        headers: authHeaders,
        body: '{}',
      }
    );
    expect(commitAfterRenameRes.status).toBe(409);
    const commitAfterRenameBody = (await commitAfterRenameRes.json()) as {
      status?: string;
      fileId?: string;
    };
    expect(commitAfterRenameBody.status).toBe('conflict');
    expect(commitAfterRenameBody.fileId).toBe(replacementId);

    const initAuditRows = await adminPool.query(
      `SELECT status FROM audit_logs
       WHERE tenant_id = $1
         AND action = 'sync.upload.initiated'
         AND target_id = $2
         AND metadata_json->>'sessionId' = $3`,
      [tenantA, replacementId, validInit.sessionId]
    );
    expect(initAuditRows.rows).toHaveLength(1);
    expect(initAuditRows.rows[0]?.status).toBe('allowed');
  });

  it('enforces Phase 4 hardening: previewer isolation, upload authz/soft-delete, reserved tag/DLP epoch, and MIME/extract guards', async () => {
    const authHeaders = {
      'Content-Type': 'application/json',
      'X-Oltp-Tenant-Id': tenantA,
      'X-Oltp-User-Id': userA,
    };

    // C-2: previewer (no item.download) calling /bootstrap or /delta gets 403 (zero entry/cursor/tombstone leak).
    const previewer = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-previewer@example.test', 'Previewer', 'member', 'member', 'active')`,
      [previewer, tenantA]
    );
    await adminPool.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES ($1, $2, 'folder', $3, 'user', $4, 'previewer', $5)`,
      [crypto.randomUUID(), tenantA, rootFolderA, previewer, userA]
    );
    const prevBootRes = await fetch(
      `${serverUrl}/v1/oltp/sync/bootstrap?folderId=${rootFolderA}&limit=1`,
      { headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': previewer } }
    );
    expect(prevBootRes.status).toBe(403);

    const deletedProbeId = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO sync_changes (tenant_id, entity_type, entity_id, folder_id, action, payload_json)
       VALUES ($1, 'file', $2, $3, 'file.deleted', '{}'::jsonb)`,
      [tenantA, deletedProbeId, rootFolderA]
    );
    const prevDeltaRes = await fetch(
      `${serverUrl}/v1/oltp/sync/delta?folderId=${rootFolderA}&sinceSeq=0`,
      { headers: { 'X-Oltp-Tenant-Id': tenantA, 'X-Oltp-User-Id': previewer } }
    );
    expect(prevDeltaRes.status).toBe(403);

    // H-5a: zero-permission user calling initSyncUpload with deep path gets 403 (never 400 MAX_DEPTH_EXCEEDED).
    const noPermUser = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-noperm@example.test', 'No Perm', 'member', 'member', 'active')`,
      [noPermUser, tenantA]
    );
    const deepPayload = Buffer.from('probe', 'utf8');
    const deepInitRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': noPermUser,
      },
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: Array.from({ length: 18 }, (_, i) => `p${i}`).join('/') + '/x.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(deepPayload),
        totalSizeBytes: deepPayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(deepInitRes.status).toBe(403);

    // H-5b: commitSyncUpload into a folder whose ancestor was soft-deleted fails with 404.
    const ancestorId = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: rootFolderA,
          name: 'ToBeDeletedAncestor',
        })
      )
    ).folderId;
    const childDirId = (
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: ancestorId,
          name: 'ChildUnderDeleted',
        })
      )
    ).folderId;
    const softDelPayload = Buffer.from('soft-delete-commit-race', 'utf8');
    const sdInitRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        folderId: rootFolderA,
        relativePath: 'ToBeDeletedAncestor/ChildUnderDeleted/raced.txt',
        mimeType: 'text/plain',
        expectedVersion: null,
        expectedSha256: sha256Hex(softDelPayload),
        totalSizeBytes: softDelPayload.length,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      }),
    });
    expect(sdInitRes.status).toBe(201);
    const { sessionId: sdSid } = (await sdInitRes.json()) as { sessionId: string };
    const sdPutRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/${sdSid}/chunks/0`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Chunk-Sha256': sha256Hex(softDelPayload),
        'X-Oltp-Tenant-Id': tenantA,
        'X-Oltp-User-Id': userA,
      },
      body: softDelPayload,
    });
    expect(sdPutRes.status).toBe(200);
    await adminPool.query(
      `UPDATE folders SET deleted_at = now() WHERE tenant_id = $1 AND id = $2`,
      [tenantA, ancestorId]
    );
    const sdCommitRes = await fetch(`${serverUrl}/v1/oltp/sync/uploads/${sdSid}/commit`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    expect(sdCommitRes.status).toBe(404);
    expect(childDirId).toBeTruthy();

    // H-7: Draflow governance rejects reserved tag 'quarantined' (case-insensitive).
    expect(() => validateGovernanceActionPayload('tag', { tags: ['Quarantined'] })).toThrow(
      /quarantined/i
    );
    try {
      validateGovernanceActionPayload('tag', { tags: ['quarantined'] });
      expect.unreachable('should throw RESERVED_TAG');
    } catch (err) {
      expect((err as { code?: string; status?: number }).code).toBe('RESERVED_TAG');
      expect((err as { code?: string; status?: number }).status).toBe(400);
    }

    // H-7: enforceDlpRuleUpdate requires sec_admin, rejects name > 128 and pattern > 120 (409),
    // accepts valid Rust regexes ((?i)secret, (?<s>secret), C:\\1) (200), and bumps authz_epoch atomically.
    const secAdmin = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ($1, $2, 'sync-sec-admin@example.test', 'Sec Admin', 'sec_admin', 'member', 'active')`,
      [secAdmin, tenantA]
    );
    const secAdminHeaders = {
      'Content-Type': 'application/json',
      'X-Oltp-Tenant-Id': tenantA,
      'X-Oltp-User-Id': secAdmin,
    };
    const ruleId = crypto.randomUUID();
    await adminPool.query(
      `INSERT INTO dlp_rules (id, tenant_id, name, pattern, action, severity, enabled, owner_id)
       VALUES ($1, $2, 'Initial Rule', 'SAFE_TOKEN', 'block', 'high', true, $3)`,
      [ruleId, tenantA, secAdmin]
    );
    try {
      const epochBefore = Number(
        (
          await adminPool.query(`SELECT authz_epoch FROM tenants WHERE id = $1`, [tenantA])
        ).rows[0]?.authz_epoch
      );
      const longNameRes = await fetch(`${serverUrl}/v1/oltp/governance/dlp-rules/${ruleId}`, {
        method: 'PATCH',
        headers: secAdminHeaders,
        body: JSON.stringify({ expectedVersion: 1, name: 'a'.repeat(129) }),
      });
      expect(longNameRes.status).toBe(409);

      const longPatternRes = await fetch(`${serverUrl}/v1/oltp/governance/dlp-rules/${ruleId}`, {
        method: 'PATCH',
        headers: secAdminHeaders,
        body: JSON.stringify({ expectedVersion: 1, pattern: 'a'.repeat(121) }),
      });
      expect(longPatternRes.status).toBe(409);

      const namedCaptureRes = await fetch(`${serverUrl}/v1/oltp/governance/dlp-rules/${ruleId}`, {
        method: 'PATCH',
        headers: secAdminHeaders,
        body: JSON.stringify({ expectedVersion: 1, pattern: '(?<s>secret)' }),
      });
      expect(namedCaptureRes.status).toBe(200);

      const escapedBackslashRes = await fetch(
        `${serverUrl}/v1/oltp/governance/dlp-rules/${ruleId}`,
        {
          method: 'PATCH',
          headers: secAdminHeaders,
          body: JSON.stringify({ expectedVersion: 2, pattern: 'C:\\\\1' }),
        }
      );
      expect(escapedBackslashRes.status).toBe(200);

      const validUpdateRes = await fetch(`${serverUrl}/v1/oltp/governance/dlp-rules/${ruleId}`, {
        method: 'PATCH',
        headers: secAdminHeaders,
        body: JSON.stringify({ expectedVersion: 3, name: 'Updated Rule', pattern: '(?i)secret' }),
      });
      expect(validUpdateRes.status).toBe(200);
      const epochAfter = Number(
        (
          await adminPool.query(`SELECT authz_epoch FROM tenants WHERE id = $1`, [tenantA])
        ).rows[0]?.authz_epoch
      );
      expect(epochAfter).toBe(epochBefore + 3);
    } finally {
      await adminPool.query(`DELETE FROM dlp_rules WHERE id = $1`, [ruleId]);
    }

    // H-4 / H-8: %PDF- bytes declared as text/plain, 0-byte PDF, and /v1/extract 400 map to DLP_UNSUPPORTED_FORMAT.
    let extractCalls = 0;
    const strictInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async (url) => {
        if (String(url).endsWith('/v1/extract')) {
          extractCalls += 1;
          return new Response(JSON.stringify({ code: 'INVALID_PAYLOAD' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response('unexpected', { status: 500 });
      }
    )!;

    const spoofVerdict = await strictInspector.inspect({
      tenantId: tenantA,
      fileId: crypto.randomUUID(),
      fileVersion: '1',
      fileName: 'spoof.txt',
      mimeType: 'text/plain',
      classification: 'confidential',
      bytes: Buffer.from('%PDF-1.7\nhello\n%%EOF\n', 'utf8'),
      dlpRules: [],
    });
    expect(spoofVerdict).toEqual(
      expect.objectContaining({ allowed: false, code: 'DLP_UNSUPPORTED_FORMAT' })
    );

    const zeroPdfVerdict = await strictInspector.inspect({
      tenantId: tenantA,
      fileId: crypto.randomUUID(),
      fileVersion: '1',
      fileName: 'empty.pdf',
      mimeType: 'application/pdf',
      classification: 'confidential',
      bytes: Buffer.alloc(0),
      dlpRules: [],
    });
    expect(zeroPdfVerdict).toEqual(
      expect.objectContaining({ allowed: false, code: 'DLP_UNSUPPORTED_FORMAT' })
    );
    expect(extractCalls).toBe(0);

    const badPdfVerdict = await strictInspector.inspect({
      tenantId: tenantA,
      fileId: crypto.randomUUID(),
      fileVersion: '1',
      fileName: 'corrupt.pdf',
      mimeType: 'application/pdf',
      classification: 'confidential',
      bytes: Buffer.from('%PDF-1.4\nbroken', 'utf8'),
      dlpRules: [],
    });
    expect(badPdfVerdict).toEqual(
      expect.objectContaining({ allowed: false, code: 'DLP_UNSUPPORTED_FORMAT' })
    );
    expect(extractCalls).toBe(1);

    // Rust inline-flag regex syntax (?i)secret must be forwarded to /v1/dlp/scan (never rejected by JS RegExp),
    // and HTTP 400 from /v1/dlp/scan maps to DLP_UNSUPPORTED_RULE.
    const seenPatterns: string[] = [];
    const rustRegexInspector = createSyncContentInspectorFromEnv(
      {
        CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
        CONTENT_ENGINE_INTERNAL_TOKEN: '0123456789abcdef0123456789abcdef',
      },
      async (url, init) => {
        if (String(url).endsWith('/v1/dlp/scan')) {
          const body = JSON.parse(String(init?.body ?? '{}')) as {
            operationId: string;
            text: string;
            rules: Array<{ patternType: string; customPattern?: string }>;
          };
          for (const r of body.rules) {
            if (r.patternType === 'custom_regex' && r.customPattern) {
              seenPatterns.push(r.customPattern);
            }
          }
          if (seenPatterns.includes('[unclosed')) {
            return new Response(JSON.stringify({ code: 'INVALID_RULE_PATTERN' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: body.operationId,
              profile: 'required',
              outcome: 'allow',
              inputSha256: sha256Hex(Buffer.from(body.text, 'utf8')),
              matched: false,
              findings: [],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response('unexpected', { status: 500 });
      }
    )!;
    const inlineFlagVerdict = await rustRegexInspector.inspect({
      tenantId: tenantA,
      fileId: crypto.randomUUID(),
      fileVersion: '1',
      fileName: 'note.txt',
      mimeType: 'text/plain',
      classification: 'confidential',
      bytes: Buffer.from('clean text', 'utf8'),
      dlpRules: [
        { id: 'r-inline', name: 'Inline Flag', pattern: '(?i)secret', action: 'block' },
        { id: 'r-named', name: 'Named Capture', pattern: '(?<s>secret)', action: 'block' },
        { id: 'r-escaped', name: 'Escaped Backslash', pattern: 'C:\\\\1', action: 'block' },
      ],
    });
    expect(inlineFlagVerdict).toEqual({ allowed: true });
    expect(seenPatterns).toEqual(['(?i)secret', '(?<s>secret)', 'C:\\\\1']);

    const badRustRegexVerdict = await rustRegexInspector.inspect({
      tenantId: tenantA,
      fileId: crypto.randomUUID(),
      fileVersion: '1',
      fileName: 'note.txt',
      mimeType: 'text/plain',
      classification: 'confidential',
      bytes: Buffer.from('clean text', 'utf8'),
      dlpRules: [{ id: 'r-bad', name: 'Bad Regex', pattern: '[unclosed', action: 'block' }],
    });
    expect(badRustRegexVerdict).toEqual(
      expect.objectContaining({ allowed: false, code: 'DLP_UNSUPPORTED_RULE' })
    );
  });

  it('Batch B-3: authz negative tests for sync-repository', async () => {
    const localStore = createFsSyncObjectStore(storeDir);
    const suf = crypto.randomUUID().slice(0, 6);
    const ownerId = `u-sb3-own-${suf}`;
    const owner2Id = `u-sb3-own2-${suf}`;
    const viewerId = `u-sb3-vw-${suf}`;
    const previewerId = `u-sb3-pv-${suf}`;
    const uploaderId = `u-sb3-up-${suf}`;
    const outsiderId = `u-sb3-out-${suf}`;
    const suspId = `u-sb3-su-${suf}`;

    const mkUser = (id: string, role: OltpAuthUser['role'] = 'member'): OltpAuthUser => ({
      id,
      tenantId: tenantA,
      email: `${id}@sb3.test`,
      role,
      userType: 'member',
      status: 'active',
    });
    const adminUser = mkUser(userA, 'sys_admin');
    const ownerU = mkUser(ownerId);
    const owner2U = mkUser(owner2Id);
    const viewerU = mkUser(viewerId);
    const previewerU = mkUser(previewerId);
    const uploaderU = mkUser(uploaderId);
    const outsiderU = mkUser(outsiderId);
    const suspU = mkUser(suspId);

    const rootFolder = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values([
          { id: ownerId, tenant_id: tenantA, email: ownerU.email, display_name: 'SB3 Owner', role: 'member', user_type: 'member', status: 'active' },
          { id: owner2Id, tenant_id: tenantA, email: owner2U.email, display_name: 'SB3 Owner2', role: 'member', user_type: 'member', status: 'active' },
          { id: viewerId, tenant_id: tenantA, email: viewerU.email, display_name: 'SB3 Viewer', role: 'member', user_type: 'member', status: 'active' },
          { id: previewerId, tenant_id: tenantA, email: previewerU.email, display_name: 'SB3 Previewer', role: 'member', user_type: 'member', status: 'active' },
          { id: uploaderId, tenant_id: tenantA, email: uploaderU.email, display_name: 'SB3 Uploader', role: 'member', user_type: 'member', status: 'active' },
          { id: outsiderId, tenant_id: tenantA, email: outsiderU.email, display_name: 'SB3 Outsider', role: 'member', user_type: 'member', status: 'active' },
          { id: suspId, tenant_id: tenantA, email: suspU.email, display_name: 'SB3 Suspended', role: 'member', user_type: 'member', status: 'suspended' },
        ])
        .execute();
      const rf = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        parentId: null,
        name: `SB3Root-${suf}`,
      });
      const of = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        parentId: null,
        name: `SB3Other-${suf}`,
      });
      await tx
        .insertInto('permissions')
        .values([
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: rf.folderId, grantee_type: 'user', grantee_id: ownerId, role: 'editor', granted_by: userA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: rf.folderId, grantee_type: 'user', grantee_id: owner2Id, role: 'editor', granted_by: userA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: of.folderId, grantee_type: 'user', grantee_id: ownerId, role: 'viewer', granted_by: userA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: rf.folderId, grantee_type: 'user', grantee_id: viewerId, role: 'viewer', granted_by: userA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: rf.folderId, grantee_type: 'user', grantee_id: previewerId, role: 'previewer', granted_by: userA },
          { id: crypto.randomUUID(), tenant_id: tenantA, target_type: 'folder', target_id: rf.folderId, grantee_type: 'user', grantee_id: uploaderId, role: 'uploader', granted_by: userA },
        ])
        .execute();
      return { rootId: rf.folderId, otherId: of.folderId };
    });

    const bytes = Buffer.from('batch-b3-sync-payload-1234', 'utf8');
    const sha = sha256Hex(bytes);

    // Seed an active file in rootId
    const initExisting = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownerU, {
        folderId: rootFolder.rootId,
        relativePath: 'existing.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    expect(initExisting.status).toBe('open');
    if (initExisting.status !== 'open') throw new Error('expected open');
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      uploadSyncChunk(tx, ownerU, localStore, {
        sessionId: initExisting.sessionId,
        chunkIndex: 0,
        bytes,
        chunkSha256: sha,
      })
    );
    const committedExisting = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      commitSyncUpload(tx, ownerU, localStore, undefined, { sessionId: initExisting.sessionId })
    );
    if (committedExisting.result.status !== 'committed') throw new Error('expected committed');
    const existingFileId = committedExisting.result.fileId;

    // Mint API tokens
    const uploaderTok = await createApiToken(dbHandle.db, uploaderU, {
      name: `sb3-up-${suf}`,
      scopes: ['files:create'],
      folderIds: [rootFolder.rootId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const viewerReadTok = await createApiToken(dbHandle.db, viewerU, {
      name: `sb3-vw-${suf}`,
      scopes: ['files:metadata:read'],
      folderIds: [rootFolder.rootId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const ownerCreateTok = await createApiToken(dbHandle.db, ownerU, {
      name: `sb3-own-cr-${suf}`,
      scopes: ['files:create'],
      folderIds: [rootFolder.rootId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const ownerCreateTok2 = await createApiToken(dbHandle.db, ownerU, {
      name: `sb3-own-cr2-${suf}`,
      scopes: ['files:create'],
      folderIds: [rootFolder.rootId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const dlRootTok = await createApiToken(dbHandle.db, viewerU, {
      name: `sb3-dl-root-${suf}`,
      scopes: ['files:content:read'],
      folderIds: [rootFolder.rootId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});
    const dlOtherTok = await createApiToken(dbHandle.db, adminUser, {
      name: `sb3-dl-other-${suf}`,
      scopes: ['files:content:read'],
      folderIds: [rootFolder.otherId],
      includeSubfolders: false,
      expiresInDays: 7,
    }, {});

    const withTok = (u: OltpAuthUser, tok: Awaited<ReturnType<typeof createApiToken>>): OltpAuthUser => ({
      ...u,
      apiToken: {
        id: tok.apiToken.id,
        tokenPrefix: tok.token.slice(0, 12),
        scopes: tok.apiToken.scopes,
        folderIds: tok.apiToken.folderIds,
        includeSubfolders: tok.apiToken.includeSubfolders,
        expiresAt: tok.apiToken.expiresAt,
      },
    });

    // L243 — ensureActiveUser rejects suspended caller
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        getSyncBootstrap(tx, suspU, { folderId: rootFolder.rootId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'USER_INACTIVE' });

    // L985 — positive: uploader with apiToken (no item.download) can initSyncUpload
    const upTokUser = withTok(uploaderU, uploaderTok);
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, upTokUser, {
          folderId: rootFolder.rootId,
          relativePath: 'tok-new.txt',
          expectedSha256: sha,
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).resolves.toMatchObject({ status: 'open', sessionId: expect.any(String) });

    // L986 — negative: viewer with apiToken (has folder.list+download, no upload cap) fails 403 BEFORE 400 sha check
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, withTok(viewerU, viewerReadTok), {
          folderId: rootFolder.rootId,
          relativePath: 'tok-deny.txt',
          expectedSha256: 'not-a-sha',
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L1009 — includeSubfolders: false rejects nested relativePath BEFORE 400 sha check
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, upTokUser, {
          folderId: rootFolder.rootId,
          relativePath: 'sub/nested.txt',
          expectedSha256: 'not-a-sha',
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'TOKEN_FOLDER_OUT_OF_SCOPE' });

    // L1211 — non-token viewer passes root check, fails subfolder create (folder.create missing)
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, viewerU, {
          folderId: rootFolder.rootId,
          relativePath: 'newsub/file.txt',
          expectedSha256: sha,
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN', message: expect.stringContaining('folder.create') });

    // L1276 — non-token viewer passes root check, fails target folder upload cap
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, viewerU, {
          folderId: rootFolder.rootId,
          relativePath: 'root-only.txt',
          expectedSha256: sha,
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // Open sessions for uploadSyncChunk & commitSyncUpload tests
    const ownTokU = withTok(ownerU, ownerCreateTok);
    const ownTokU2 = withTok(ownerU, ownerCreateTok2);
    const tokSessChunk = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownTokU, {
        folderId: rootFolder.rootId,
        relativePath: 'tok-chunk.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    const tokSessCommit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownTokU, {
        folderId: rootFolder.rootId,
        relativePath: 'tok-commit.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    const nonTokSessChunk = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownerU, {
        folderId: rootFolder.rootId,
        relativePath: 'nontok-chunk.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    const nonTokSessCommit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownerU, {
        folderId: rootFolder.rootId,
        relativePath: 'nontok-commit.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    const updSessChunk = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, ownerU, {
        folderId: rootFolder.rootId,
        relativePath: 'existing.txt',
        expectedFileId: existingFileId,
        expectedVersion: '1',
        expectedSha256: sha256Hex(Buffer.from('v2-chunk-data', 'utf8')),
        totalSizeBytes: 13,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    const upTokCollideSess = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      initSyncUpload(tx, upTokUser, {
        folderId: rootFolder.rootId,
        relativePath: 'collide-ver.txt',
        expectedSha256: sha,
        totalSizeBytes: bytes.byteLength,
        chunkSizeBytes: 4096,
        chunkCount: 1,
      })
    );
    if (
      tokSessChunk.status !== 'open' ||
      tokSessCommit.status !== 'open' ||
      nonTokSessChunk.status !== 'open' ||
      nonTokSessCommit.status !== 'open' ||
      updSessChunk.status !== 'open' ||
      upTokCollideSess.status !== 'open'
    ) {
      throw new Error('expected all sessions open');
    }

    // Upload chunk 0 for commit sessions while credentials & ACLs are still valid
    for (const [u, sid] of [
      [ownTokU, tokSessCommit.sessionId],
      [ownerU, nonTokSessCommit.sessionId],
      [upTokUser, upTokCollideSess.sessionId],
    ] as const) {
      await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, u, localStore, {
          sessionId: sid,
          chunkIndex: 0,
          bytes,
          chunkSha256: sha,
        })
      );
    }

    // L1494 & L1693 — wrong user (another editor with valid folder ACL so bypassing L1494/L1693 succeeds)
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, owner2U, localStore, { sessionId: nonTokSessChunk.sessionId, chunkIndex: 0, bytes, chunkSha256: sha })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        commitSyncUpload(tx, owner2U, localStore, undefined, { sessionId: nonTokSessCommit.sessionId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L1497 & L1696 — same user, different apiToken.id
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, ownTokU2, localStore, { sessionId: tokSessChunk.sessionId, chunkIndex: 0, bytes, chunkSha256: sha })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        commitSyncUpload(tx, ownTokU2, localStore, undefined, { sessionId: tokSessCommit.sessionId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L1990 — collide-ver.txt created concurrently while session.file_id is null and uploader lacks item.upload_version on file
    const collideFileId = crypto.randomUUID();
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('files')
        .values({
          id: collideFileId,
          tenant_id: tenantA,
          folder_id: rootFolder.rootId,
          name: 'collide-ver.txt',
          extension: 'txt',
          mime_type: 'text/plain',
          size_bytes: String(bytes.byteLength),
          upload_state: 'active',
          classification: 'unset',
          version: '1',
          created_by: userA,
          updated_by: userA,
        })
        .execute();
    });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        commitSyncUpload(tx, upTokUser, localStore, undefined, { sessionId: upTokCollideSess.sessionId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L1261, L1270, L1511, L1521, L1710, L1720 — directly revoke ownerCreateTok in DB without bumping authz_epoch
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('api_tokens')
        .set({ revoked_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', ownerCreateTok.apiToken.id)
        .execute()
    );
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        initSyncUpload(tx, ownTokU, {
          folderId: rootFolder.rootId,
          relativePath: 'stale-init.txt',
          expectedSha256: sha,
          totalSizeBytes: bytes.byteLength,
          chunkSizeBytes: 4096,
          chunkCount: 1,
        })
      )
    ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, ownTokU, localStore, { sessionId: tokSessChunk.sessionId, chunkIndex: 0, bytes, chunkSha256: sha })
      )
    ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        commitSyncUpload(tx, ownTokU, localStore, undefined, { sessionId: tokSessCommit.sessionId })
      )
    ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L1554 — move existingFileId to otherFolder (where ownerU only has viewer) without bumping authz_epoch
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ folder_id: rootFolder.otherId })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', existingFileId)
        .execute()
    );
    const v2Buf = Buffer.from('v2-chunk-data', 'utf8');
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, ownerU, localStore, {
          sessionId: updSessChunk.sessionId,
          chunkIndex: 0,
          bytes: v2Buf,
          chunkSha256: sha256Hex(v2Buf),
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L1533 & L1744 — downgrade ownerU on rootFolder to viewer directly in DB without bumping authz_epoch
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('permissions')
        .set({ role: 'viewer' })
        .where('tenant_id', '=', tenantA)
        .where('target_type', '=', 'folder')
        .where('target_id', '=', rootFolder.rootId)
        .where('grantee_id', '=', ownerId)
        .execute()
    );
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        uploadSyncChunk(tx, ownerU, localStore, { sessionId: nonTokSessChunk.sessionId, chunkIndex: 0, bytes, chunkSha256: sha })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        commitSyncUpload(tx, ownerU, localStore, undefined, { sessionId: nonTokSessCommit.sessionId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // Move existingFileId back to rootId for downloadSyncChunk checks
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('files')
        .set({ folder_id: rootFolder.rootId })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', existingFileId)
        .execute()
    );

    // L2413 — active apiToken scoped to otherId on file in rootId -> masked as 404 FILE_NOT_FOUND
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        downloadSyncChunk(tx, withTok(adminUser, dlOtherTok), localStore, { fileId: existingFileId, offset: 0, length: 4 })
      )
    ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

    // L2403 & L2412 — revoked DB token with stale in-memory apiToken -> 401
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('api_tokens')
        .set({ revoked_at: new Date() })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', dlRootTok.apiToken.id)
        .execute()
    );
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        downloadSyncChunk(tx, withTok(viewerU, dlRootTok), localStore, { fileId: existingFileId, offset: 0, length: 4 })
      )
    ).rejects.toMatchObject({ status: 401, code: 'TOKEN_EXPIRED_OR_REVOKED' });

    // L2422 — outsider with no ACL -> 404 FILE_NOT_FOUND
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        downloadSyncChunk(tx, outsiderU, localStore, { fileId: existingFileId, offset: 0, length: 4 })
      )
    ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

    // L2431 — previewer has accessMode 'full' but no item.download -> 403 FORBIDDEN
    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        downloadSyncChunk(tx, previewerU, localStore, { fileId: existingFileId, offset: 0, length: 4 })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    // L756 — getSyncDelta hasDirectFileDownloadGrant concurrent READ COMMITTED hard-delete + folder downgrade
    {
      const deltaRoot = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const dr = await createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: null,
          name: `SB3Delta-${suf}`,
        });
        await tx
          .insertInto('permissions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: dr.folderId,
            grantee_type: 'user',
            grantee_id: viewerId,
            role: 'viewer',
            granted_by: userA,
          })
          .execute();
        return dr.folderId;
      });
      const boot = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        getSyncBootstrap(tx, viewerU, { folderId: deltaRoot })
      );
      const ghostFileId = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('files')
          .values({
            id: ghostFileId,
            tenant_id: tenantA,
            folder_id: deltaRoot,
            name: 'ghost-delta.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '4',
            upload_state: 'active',
            classification: 'unset',
            version: '1',
            deleted_at: new Date(),
            created_by: userA,
            updated_by: userA,
          })
          .execute();
        await tx
          .insertInto('sync_changes')
          .values({
            tenant_id: tenantA,
            entity_type: 'file',
            entity_id: ghostFileId,
            folder_id: deltaRoot,
            action: 'file.deleted',
            payload_json: {},
          })
          .execute();
      });
      let deltaHookFired = false;
      const filesSelectIds = new Set<string>();
      const deltaRacePlugin: KyselyPlugin = {
        transformQuery(args) {
          if (
            !deltaHookFired &&
            args.node.kind === 'SelectQueryNode' &&
            JSON.stringify(args.node).includes('"files"') &&
            JSON.stringify(args.node).includes('"file_objects"')
          ) {
            filesSelectIds.add(args.queryId.queryId);
          }
          return args.node;
        },
        async transformResult(args) {
          if (filesSelectIds.delete(args.queryId.queryId) && !deltaHookFired) {
            deltaHookFired = true;
            await withTenantTransaction(dbHandle.db, tenantA, async (stx) => {
              await stx
                .updateTable('permissions')
                .set({ role: 'previewer' })
                .where('tenant_id', '=', tenantA)
                .where('target_type', '=', 'folder')
                .where('target_id', '=', deltaRoot)
                .where('grantee_id', '=', viewerId)
                .execute();
              await stx
                .deleteFrom('files')
                .where('tenant_id', '=', tenantA)
                .where('id', '=', ghostFileId)
                .execute();
            });
          }
          return args.result;
        },
      };
      const deltaRes = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        getSyncDelta(tx.withPlugin(deltaRacePlugin), viewerU, {
          folderId: deltaRoot,
          sinceSeq: boot.currentSeq,
          clientAuthzEpoch: boot.authzEpoch,
        })
      );
      expect(deltaHookFired).toBe(true);
      expect(deltaRes.resetRequired).toBe(false);
      expect(deltaRes.changes).toHaveLength(0);
    }

    // R8-P1-03: initSyncUpload refreshes rootAccess immediately after lockTenantFolderHierarchy,
    // so moving subRootId outside API token folderIds before the hierarchy lock fails closed
    // earlier with anti-oracle 404 FOLDER_NOT_FOUND (before entering the subfolder loop).
    {
      const { outerId, subRootId } = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
        const outer = await createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: null,
          name: `SB3Outer-${suf}`,
        });
        const subRoot = await createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: outer.folderId,
          name: `SB3SubRoot-${suf}`,
        });
        await createFolder(tx, {
          tenantId: tenantA,
          actorId: userA,
          actorEmail: 'sync-a@example.test',
          parentId: subRoot.folderId,
          name: 'SubDir',
        });
        await tx
          .insertInto('permissions')
          .values([
            {
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: outer.folderId,
              grantee_type: 'user',
              grantee_id: owner2Id,
              role: 'editor',
              granted_by: userA,
            },
            {
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: subRoot.folderId,
              grantee_type: 'user',
              grantee_id: owner2Id,
              role: 'editor',
              granted_by: userA,
            },
          ])
          .execute();
        return { outerId: outer.folderId, subRootId: subRoot.folderId };
      });
      const outerTok = await createApiToken(
        dbHandle.db,
        owner2U,
        {
          name: `sb3-outer-${suf}`,
          scopes: ['files:create'],
          folderIds: [outerId],
          includeSubfolders: true,
          expiresInDays: 7,
        },
        {}
      );
      let movedSubtreeInHook = false;
      const rootPermQueryIds = new Set<string>();
      const moveBeforeLockPlugin: KyselyPlugin = {
        transformQuery(args) {
          if (!movedSubtreeInHook && JSON.stringify(args.node).includes('fc_tok')) {
            rootPermQueryIds.add(args.queryId.queryId);
          }
          return args.node;
        },
        async transformResult(args) {
          if (rootPermQueryIds.delete(args.queryId.queryId) && !movedSubtreeInHook) {
            movedSubtreeInHook = true;
            await withTenantTransaction(dbHandle.db, tenantA, (stx) =>
              moveFolderSubtree(stx, {
                tenantId: tenantA,
                actorId: userA,
                actorEmail: 'sync-a@example.test',
                folderId: subRootId,
                targetParentId: null,
              })
            );
          }
          return args.result;
        },
      };
      await expect(
        withTenantTransaction(dbHandle.db, tenantA, (tx) =>
          initSyncUpload(tx.withPlugin(moveBeforeLockPlugin), withTok(owner2U, outerTok), {
            folderId: subRootId,
            relativePath: 'subdir/case-conflict.txt',
            expectedSha256: sha,
            totalSizeBytes: bytes.byteLength,
            chunkSizeBytes: 4096,
            chunkCount: 1,
          })
        )
      ).rejects.toMatchObject({ status: 404, code: 'FOLDER_NOT_FOUND' });
      expect(movedSubtreeInHook).toBe(true);
    }

    // L1299 — initSyncUpload fileAccess revoked under READ COMMITTED between targetAccess (L1274) and fileAccess (L1298)
    {
      let downgradedBeforeFileAccess = false;
      const fileTagsQueryIds = new Set<string>();
      const downgradeBeforeFileAccessPlugin: KyselyPlugin = {
        transformQuery(args) {
          if (!downgradedBeforeFileAccess && JSON.stringify(args.node).includes('"file_tags"')) {
            fileTagsQueryIds.add(args.queryId.queryId);
          }
          return args.node;
        },
        async transformResult(args) {
          if (fileTagsQueryIds.delete(args.queryId.queryId) && !downgradedBeforeFileAccess) {
            downgradedBeforeFileAccess = true;
            await withTenantTransaction(dbHandle.db, tenantA, (stx) =>
              stx
                .updateTable('permissions')
                .set({ role: 'viewer' })
                .where('tenant_id', '=', tenantA)
                .where('target_type', '=', 'folder')
                .where('target_id', '=', rootFolder.rootId)
                .where('grantee_id', '=', owner2Id)
                .execute()
            );
          }
          return args.result;
        },
      };
      try {
        await expect(
          withTenantTransaction(dbHandle.db, tenantA, (tx) =>
            initSyncUpload(tx.withPlugin(downgradeBeforeFileAccessPlugin), owner2U, {
              folderId: rootFolder.rootId,
              relativePath: 'existing.txt',
              expectedFileId: existingFileId,
              expectedVersion: '1',
              expectedSha256: sha256Hex(Buffer.from('v2-r2-race', 'utf8')),
              totalSizeBytes: 10,
              chunkSizeBytes: 4096,
              chunkCount: 1,
            })
          )
        ).rejects.toMatchObject({
          status: 403,
          code: 'FORBIDDEN',
          message: expect.stringContaining('item.upload_version capability required on file'),
        });
        expect(downgradedBeforeFileAccess).toBe(true);
      } finally {
        await withTenantTransaction(dbHandle.db, tenantA, (stx) =>
          stx
            .updateTable('permissions')
            .set({ role: 'editor' })
            .where('tenant_id', '=', tenantA)
            .where('target_type', '=', 'folder')
            .where('target_id', '=', rootFolder.rootId)
            .where('grantee_id', '=', owner2Id)
            .execute()
        );
      }
    }
  });

  it('C-12d double-defense: rejects path-only caller lacking folder.list on sync root in getSyncBootstrap and getSyncDelta', async () => {
    const suf = crypto.randomUUID().slice(0, 6);
    const pathUserId = `u-dd-path-${suf}`;
    const pathUser: OltpAuthUser = {
      id: pathUserId,
      tenantId: tenantA,
      email: `${pathUserId}@sb3.test`,
      role: 'member',
      userType: 'member',
      status: 'active',
    };
    const { ddRootId } = await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: pathUserId,
          tenant_id: tenantA,
          email: pathUser.email,
          display_name: 'DD PathOnly',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
      const root = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        parentId: null,
        name: `DDRoot-${suf}`,
      });
      const child = await createFolder(tx, {
        tenantId: tenantA,
        actorId: userA,
        actorEmail: 'sync-a@example.test',
        parentId: root.folderId,
        name: `DDChild-${suf}`,
      });
      // Grant viewer ONLY on descendant child so caller has accessMode='path' (no folder.list / item.download) on ddRootId
      await tx
        .insertInto('permissions')
        .values({
          id: crypto.randomUUID(),
          tenant_id: tenantA,
          target_type: 'folder',
          target_id: child.folderId,
          grantee_type: 'user',
          grantee_id: pathUserId,
          role: 'viewer',
          granted_by: userA,
        })
        .execute();
      return { ddRootId: root.folderId };
    });

    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        getSyncBootstrap(tx, pathUser, { folderId: ddRootId })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });

    await expect(
      withTenantTransaction(dbHandle.db, tenantA, (tx) =>
        getSyncDelta(tx, pathUser, {
          folderId: ddRootId,
          sinceSeq: 0,
          clientAuthzEpoch: '1:1',
        })
      )
    ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
  });
});
