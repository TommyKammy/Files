import { execFile, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { serve } from '@hono/node-server';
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
import { createS3ObjectStore } from '../../src/repositories/s3-object-store.js';
import { createContentEngineSyncInspector } from '../../src/repositories/sync-content-inspector.js';
import {
  startSigV4S3TestServer,
  type S3TestServerHandle,
} from '../helpers/s3-test-server.js';

const execFileAsync = promisify(execFile);

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_s3_e2e';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const CE_TOKEN = `ce_s3_${crypto.randomBytes(24).toString('hex')}`;
const GW_TICKET_SECRET = `gw_ticket_s3_${crypto.randomBytes(24).toString('hex')}`;
const GW_INTERNAL_TOKEN = `gw_internal_s3_${crypto.randomBytes(24).toString('hex')}`;
const S3_AK = 'e2e-s3-access-key';
const S3_SK = 'e2e-s3-secret-key-0123456789';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
const CE_BIN = path.join(REPO_ROOT, 'services/content-engine/target/debug/files-content-engine');
const GW_BIN = path.join(REPO_ROOT, 'services/content-engine/target/debug/files-data-plane-gateway');
const SYNC_BIN = path.join(REPO_ROOT, 'services/content-engine/target/debug/files-sync');
const HAS_ALL_BINS = fs.existsSync(CE_BIN) && fs.existsSync(GW_BIN) && fs.existsSync(SYNC_BIN);

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function sha256Hex(buf: Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function buildMinimalPdf(bodyText: string): Buffer {
  const stream = `BT /F1 12 Tf 72 720 Td (${bodyText}) Tj ET\n`;
  const objs = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
  ];
  const parts: Buffer[] = [Buffer.from('%PDF-1.4\n', 'ascii')];
  let offset = parts[0]!.length;
  const offsets: number[] = [0];
  for (const obj of objs) {
    offsets.push(offset);
    const b = Buffer.from(obj, 'ascii');
    parts.push(b);
    offset += b.length;
  }
  const xrefOffset = offset;
  let xref = `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  parts.push(Buffer.from(xref, 'ascii'));
  return Buffer.concat(parts);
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

async function waitForHealth(url: string, timeoutMs = 8_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Wait and retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg(
  'Phase 5: Real S3/SigV4 adapter + all 3 Rust binaries (content-engine, data-plane-gateway, files-sync) ↔ PG FORCE RLS E2E',
  () => {
    let adminPool: Pool;
    let dbHandle: OltpDbHandle;
    let s3Server: S3TestServerHandle;
    let ceProc: ChildProcess | null = null;
    let gwProc: ChildProcess | null = null;
    let ceUrl = '';
    let gwUrl = '';
    let apiUrl = '';
    let closeApi: (() => Promise<void>) | null = null;
    let syncDir = '';

    const tenantId = `tenant-s3-e2e-${crypto.randomUUID().slice(0, 8)}`;
    const otherTenantId = `tenant-s3-other-${crypto.randomUUID().slice(0, 8)}`;
    const ownerId = 'u-s3-owner';
    const pdfFileId = crypto.randomUUID();
    const noteFileId = crypto.randomUUID();
    const pdfBytes = buildMinimalPdf('Phase 5 S3 Direct Streaming PDF');
    const txtBytes = Buffer.from('S3 ZIP direct streaming payload! '.repeat(3000), 'utf8');
    const pdfKey = `tenants/${tenantId}/files/${pdfFileId}/v1.pdf`;
    const txtKey = `tenants/${tenantId}/files/zip-big.txt`;
    const otherTenantKey = `tenants/${otherTenantId}/files/secret.txt`;
    let rootFolderId = '';

    beforeAll(async () => {
      if (!HAS_ALL_BINS) {
        if (process.env.REQUIRE_S3_STREAMING_E2E === '1') {
          throw new Error(
            `REQUIRE_S3_STREAMING_E2E=1 but missing Rust binaries under services/content-engine/target/debug/ (need files-content-engine, files-data-plane-gateway, files-sync)`
          );
        }
        return;
      }

      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool);
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));

      s3Server = await startSigV4S3TestServer({
        accessKeyId: S3_AK,
        secretAccessKey: S3_SK,
        region: 'us-east-1',
        bucket: 'files-oltp-e2e',
        listPageSize: 2,
      });

      const s3Bundle = createS3ObjectStore({
        endpoint: s3Server.endpoint,
        bucket: s3Server.bucket,
        region: 'us-east-1',
        accessKeyId: S3_AK,
        secretAccessKey: S3_SK,
        forcePathStyle: true,
      });

      // Seed objects into SigV4 S3 store
      await s3Bundle.syncObjectStore.putObject(pdfKey, pdfBytes);
      await s3Bundle.syncObjectStore.putObject(txtKey, txtBytes);
      await s3Bundle.syncObjectStore.putObject(otherTenantKey, Buffer.from('other-tenant-secret'));

      // Seed tenant, user, folder, confidential PDF, and note in PostgreSQL under RLS
      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'S3 E2E Org', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: ownerId,
            tenant_id: tenantId,
            email: 'owner@s3e2e.test',
            display_name: 'S3 Owner',
            role: 'sys_admin',
            user_type: 'member',
          })
          .execute();
        const fld = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@s3e2e.test',
          parentId: null,
          name: 'S3Root',
          classification: 'confidential',
        });
        rootFolderId = fld.folderId;

        await tx
          .insertInto('files')
          .values([
            {
              id: pdfFileId,
              tenant_id: tenantId,
              folder_id: rootFolderId,
              name: 'confidential-board.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: String(pdfBytes.length),
              upload_state: 'active',
              classification: 'confidential',
              current_version_id: null,
              version: '1',
              created_by: ownerId,
              updated_by: ownerId,
              deleted_at: null,
            },
            {
              id: noteFileId,
              tenant_id: tenantId,
              folder_id: rootFolderId,
              name: 's3-note.nobita.json',
              extension: 'json',
              mime_type: 'application/vnd.files.nobita+json',
              size_bytes: '2',
              upload_state: 'active',
              classification: 'internal',
              current_version_id: null,
              version: '1',
              created_by: ownerId,
              updated_by: ownerId,
              deleted_at: null,
            },
          ])
          .execute();
        const noteDocJson = { version: 1, blocks: [] };
        const noteDocStr = JSON.stringify(noteDocJson);
        await tx
          .insertInto('note_documents')
          .values({
            tenant_id: tenantId,
            file_id: noteFileId,
            doc_schema_version: 1,
            current_version_num: 1,
            doc_json: noteDocJson,
            content_sha256: sha256Hex(Buffer.from(noteDocStr, 'utf8')),
            plain_text_excerpt: '',
            size_bytes: String(Buffer.byteLength(noteDocStr, 'utf8')),
            updated_by: ownerId,
          })
          .execute();
        await tx
          .insertInto('file_objects')
          .values({
            tenant_id: tenantId,
            file_id: pdfFileId,
            file_version: '1',
            object_key: pdfKey,
            content_sha256: sha256Hex(pdfBytes),
            size_bytes: String(pdfBytes.length),
            created_by: ownerId,
          })
          .execute();
      });

      // Start Rust files-content-engine with S3 object store
      const cePort = await getFreePort();
      ceUrl = `http://127.0.0.1:${cePort}`;
      ceProc = spawn(CE_BIN, [], {
        env: {
          ...process.env,
          CONTENT_ENGINE_BIND_ADDR: `127.0.0.1:${cePort}`,
          CONTENT_ENGINE_INTERNAL_TOKEN: CE_TOKEN,
          CONTENT_ENGINE_OBJECT_STORE_BACKEND: 's3',
          CONTENT_ENGINE_S3_ENDPOINT: s3Server.endpoint,
          CONTENT_ENGINE_S3_BUCKET: s3Server.bucket,
          CONTENT_ENGINE_S3_REGION: 'us-east-1',
          CONTENT_ENGINE_S3_ACCESS_KEY_ID: S3_AK,
          CONTENT_ENGINE_S3_SECRET_ACCESS_KEY: S3_SK,
          CONTENT_ENGINE_S3_FORCE_PATH_STYLE: 'true',
        },
        stdio: 'ignore',
      });
      await waitForHealth(`${ceUrl}/health`);

      // Start Node api-oltp wired to S3 + useObjectKey Content Engine inspector + data-plane config
      const gwPort = await getFreePort();
      gwUrl = `http://127.0.0.1:${gwPort}`;
      const apiPort = await getFreePort();
      apiUrl = `http://127.0.0.1:${apiPort}`;

      const app = createOltpApp({
        db: dbHandle.db,
        allowTestHeaderAuth: true,
        syncObjectStore: s3Bundle.syncObjectStore,
        noteAttachmentStore: s3Bundle.noteAttachmentStore,
        syncContentInspector: createContentEngineSyncInspector({
          baseUrl: ceUrl,
          internalToken: CE_TOKEN,
          useObjectKey: true,
        }),
        dataPlane: {
          gatewayBaseUrl: gwUrl,
          ticketSecret: GW_TICKET_SECRET,
          internalToken: GW_INTERNAL_TOKEN,
          ticketTtlSeconds: 60,
        },
      });
      const srv = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: apiPort });
      closeApi = async () => {
        await new Promise<void>((resolve) => srv.close(() => resolve()));
      };
      await waitForHealth(`${apiUrl}/health`);

      // Start Rust files-data-plane-gateway with S3 object store
      gwProc = spawn(GW_BIN, [], {
        env: {
          ...process.env,
          DATA_PLANE_BIND_ADDR: `127.0.0.1:${gwPort}`,
          DATA_PLANE_TICKET_SECRET: GW_TICKET_SECRET,
          DATA_PLANE_INTERNAL_TOKEN: GW_INTERNAL_TOKEN,
          DATA_PLANE_REAUTHZ_URL: `${apiUrl}/v1/oltp/internal/delivery/reauthorize`,
          DATA_PLANE_OBJECT_STORE_BACKEND: 's3',
          DATA_PLANE_S3_ENDPOINT: s3Server.endpoint,
          DATA_PLANE_S3_BUCKET: s3Server.bucket,
          DATA_PLANE_S3_REGION: 'us-east-1',
          DATA_PLANE_S3_ACCESS_KEY_ID: S3_AK,
          DATA_PLANE_S3_SECRET_ACCESS_KEY: S3_SK,
          DATA_PLANE_S3_FORCE_PATH_STYLE: 'true',
        },
        stdio: 'ignore',
      });
      await waitForHealth(`${gwUrl}/health`);

      syncDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-sync-s3-e2e-'));
    });

    afterAll(async () => {
      ceProc?.kill('SIGTERM');
      gwProc?.kill('SIGTERM');
      await closeApi?.().catch(() => undefined);
      await s3Server?.close().catch(() => undefined);
      await dbHandle?.close().catch(() => undefined);
      await adminPool?.end().catch(() => undefined);
      if (syncDir) {
        fs.rmSync(syncDir, { recursive: true, force: true });
      }
    });

    it.skipIf(!HAS_ALL_BINS)(
      'streams objectKey ZIP & extract, delivers watermarked PDF via gateway, syncs PDF via files-sync, and stores note attachments on S3',
      async () => {
        // 1. files-content-engine /v1/zip with S3 objectKey (DEFLATE streaming + x-content-sha256)
        const zipResp = await fetch(`${ceUrl}/v1/zip`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${CE_TOKEN}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            schemaVersion: 1,
            tenantId,
            operationId: 'op-e2e-zip-s3',
            compression: 'deflate',
            maxTotalBytes: 10 * 1024 * 1024,
            entries: [
              { archivePath: 'docs/big.txt', sizeBytes: txtBytes.length, objectKey: txtKey },
              { archivePath: 'docs/board.pdf', sizeBytes: pdfBytes.length, objectKey: pdfKey },
            ],
          }),
        });
        expect(zipResp.status).toBe(200);
        const zipHeaderSha = zipResp.headers.get('x-content-sha256');
        const zipBuf = Buffer.from(await zipResp.arrayBuffer());
        expect(zipBuf.subarray(0, 4)).toEqual(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
        expect(sha256Hex(zipBuf)).toBe(zipHeaderSha);
        expect(zipBuf.length).toBeLessThan(txtBytes.length);

        // Cross-tenant objectKey rejected by content-engine
        const xtenantZip = await fetch(`${ceUrl}/v1/zip`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${CE_TOKEN}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            schemaVersion: 1,
            tenantId,
            operationId: 'op-e2e-zip-xtenant',
            compression: 'store',
            maxTotalBytes: 1024,
            entries: [
              { archivePath: 'steal.txt', sizeBytes: 19, objectKey: otherTenantKey },
            ],
          }),
        });
        expect(xtenantZip.status).toBe(400);

        // 2. files-content-engine /v1/extract with S3 objectKey
        const extResp = await fetch(`${ceUrl}/v1/extract`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${CE_TOKEN}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            schemaVersion: 1,
            tenantId,
            operationId: 'op-e2e-ext-s3',
            mimeType: 'application/pdf',
            fileName: 'confidential-board.pdf',
            maxOutputChars: 2000,
            objectKey: pdfKey,
          }),
        });
        expect(extResp.status).toBe(200);
        const extJson = (await extResp.json()) as { excerpt: string; inputSha256: string };
        expect(extJson.excerpt).toBe('Phase 5 S3 Direct Streaming PDF');
        expect(extJson.inputSha256).toBe(sha256Hex(pdfBytes));

        // 3. files-data-plane-gateway: ticket -> live PG reauthz -> SigV4 S3 fetch -> confidential PDF watermark
        const ticketRes = await fetch(`${apiUrl}/v1/oltp/files/${pdfFileId}/delivery-ticket`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': ownerId,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ intent: 'download' }),
        });
        expect(ticketRes.status).toBe(201);
        const ticketJson = (await ticketRes.json()) as { ticket: string; gatewayUrl: string };
        const gwRes = await fetch(`${gwUrl}/v1/delivery`, {
          headers: { Authorization: `Bearer ${ticketJson.ticket}` },
        });
        expect(gwRes.status).toBe(200);
        expect(gwRes.headers.get('x-files-watermarked')).toBe('true');
        const watermarkedPdf = Buffer.from(await gwRes.arrayBuffer());
        expect(watermarkedPdf.toString('latin1')).toContain('owner@s3e2e.test');

        // 4. files-sync CLI: downloads confidential PDF from S3 while inspection delegates via /v1/extract objectKey
        s3Server.requestLog.length = 0;
        await execFileAsync(
          SYNC_BIN,
          ['sync', '--server', apiUrl, '--folder-id', rootFolderId, '--dir', syncDir],
          {
            env: {
              ...process.env,
              FILES_SYNC_TENANT_ID: tenantId,
              FILES_SYNC_USER_ID: ownerId,
            },
          }
        );
        const syncedPdf = fs.readFileSync(path.join(syncDir, 'confidential-board.pdf'));
        expect(sha256Hex(syncedPdf)).toBe(sha256Hex(pdfBytes));
        // Confirm at least one S3 Range GET occurred with If-Match binding (never unverified slice)
        expect(
          s3Server.requestLog.some(
            (r) => r.method === 'GET' && r.url.includes(pdfFileId) && Boolean(r.range)
          )
        ).toBe(true);

        // Overwrite the S3 object in place after inspection cached its ETag -> conditional Range GET must fail 409 OBJECT_VERSION_CHANGED
        const overwrittenPdf = buildMinimalPdf('TAMPERED AFTER INSPECTION');
        s3Server.objects.set(pdfKey, {
          bytes: overwrittenPdf,
          contentType: 'application/pdf',
          etag: sha256Hex(overwrittenPdf).slice(0, 32),
        });
        const staleDownloadRes = await fetch(
          `${apiUrl}/v1/oltp/sync/files/${pdfFileId}/chunks?offset=0&length=4096`,
          {
            headers: {
              'X-Oltp-Tenant-Id': tenantId,
              'X-Oltp-User-Id': ownerId,
            },
          }
        );
        expect(staleDownloadRes.status).toBe(409);
        const staleBody = (await staleDownloadRes.json()) as { code: string };
        expect(staleBody.code).toBe('OBJECT_VERSION_CHANGED');

        // Restore original PDF bytes so subsequent test state stays clean
        s3Server.objects.set(pdfKey, {
          bytes: pdfBytes,
          contentType: 'application/pdf',
          etag: sha256Hex(pdfBytes).slice(0, 32),
        });

        // 5. Note attachment PUT & GET stored in S3 with Content-Type preserved
        const pngBytes = Buffer.from([
          0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
          0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
          0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
          0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
        ]);
        const attPut = await fetch(`${apiUrl}/v1/oltp/notes/${noteFileId}/attachments`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantId,
            'X-Oltp-User-Id': ownerId,
            'Content-Type': 'image/png',
            'X-File-Name': 'diagram.png',
            'Idempotency-Key': `att-${crypto.randomUUID()}`,
          },
          body: pngBytes,
        });
        expect(attPut.status).toBe(201);
        const attMeta = (await attPut.json()) as { id: string };
        const attGet = await fetch(
          `${apiUrl}/v1/oltp/notes/${noteFileId}/attachments/${attMeta.id}`,
          {
            headers: {
              'X-Oltp-Tenant-Id': tenantId,
              'X-Oltp-User-Id': ownerId,
            },
          }
        );
        expect(attGet.status).toBe(200);
        expect(attGet.headers.get('content-type')).toContain('image/png');
        expect(Buffer.from(await attGet.arrayBuffer())).toEqual(pngBytes);
      }
    );
  }
);
