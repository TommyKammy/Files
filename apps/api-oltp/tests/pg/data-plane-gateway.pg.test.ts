import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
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
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  issueDeliveryTicket,
  reauthorizeDelivery,
} from '../../src/repositories/delivery-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_dataplane';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const TICKET_SECRET = `dp_ticket_${crypto.randomBytes(24).toString('hex')}`;
const INTERNAL_TOKEN = `dp_internal_${crypto.randomBytes(24).toString('hex')}`;

const REPO_ROOT = path.resolve(import.meta.dirname, '../../../..');
const DEFAULT_GW_BIN = path.join(
  REPO_ROOT,
  'services/content-engine/target/debug/files-data-plane-gateway'
);
const GW_BIN = process.env.DATA_PLANE_GATEWAY_BIN?.trim() || DEFAULT_GW_BIN;
const HAS_GW_BIN = fs.existsSync(GW_BIN);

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
  for (let i = 1; i < offsets.length; i++) {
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

describe.skipIf(!ADMIN_URL)(
  'Phase 4 Issue 4.2: Rust Data Plane Gateway & OLTP Re-authorization (PG + FORCE RLS)',
  () => {
    let adminPool: Pool;
    let appDbHandle: OltpDbHandle;
    let objectDir: string;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      appDbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD));
      objectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-dp-objs-'));
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
      if (objectDir) {
        fs.rmSync(objectDir, { recursive: true, force: true });
      }
    });

    it('issues HMAC tickets, enforces FORCE RLS + live revocation + epoch invalidation, and executes live Rust Gateway <-> Node Control Plane E2E', async () => {
      const tenantA = `tenant-dp-a-${crypto.randomUUID().slice(0, 8)}`;
      const tenantB = `tenant-dp-b-${crypto.randomUUID().slice(0, 8)}`;
      const ownerA = 'u-dp-owner-a';
      const viewerA = 'u-dp-viewer-a';
      const adminB = 'u-dp-admin-b';

      let folderId = '';
      let viewerPermId = '';
      const cleanPdfId = crypto.randomUUID();
      const piiTxtId = crypto.randomUUID();
      const opaqueBinId = crypto.randomUUID();
      const internalTxtId = crypto.randomUUID();
      const corruptTxtId = crypto.randomUUID();
      const encPdfId = crypto.randomUUID();
      const shareGrantId = crypto.randomUUID();

      const cleanPdfBytes = buildMinimalPdf('Board Quarterly Confidential Summary');
      const piiTxtBytes = Buffer.from('Sensitive customer card 4111-1111-1111-1111 record', 'utf8');
      const opaqueBinBytes = Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x10]);
      const internalTxtBytes = Buffer.from('Normal internal memo content', 'utf8');
      const corruptTxtBytes = Buffer.from('original-clean-bytes', 'utf8');
      const encPdfBytes = Buffer.from('%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF\n', 'ascii');

      const writeObj = (relKey: string, content: Buffer) => {
        const full = path.join(objectDir, relKey);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      };

      const objKeys = {
        cleanPdf: `${tenantA}/${cleanPdfId}/v1.pdf`,
        piiTxt: `${tenantA}/${piiTxtId}/v1.txt`,
        opaqueBin: `${tenantA}/${opaqueBinId}/v1.bin`,
        internalTxt: `${tenantA}/${internalTxtId}/v1.txt`,
        corruptTxt: `${tenantA}/${corruptTxtId}/v1.txt`,
        encPdf: `${tenantA}/${encPdfId}/v1.pdf`,
      };
      writeObj(objKeys.cleanPdf, cleanPdfBytes);
      writeObj(objKeys.piiTxt, piiTxtBytes);
      writeObj(objKeys.opaqueBin, opaqueBinBytes);
      writeObj(objKeys.internalTxt, internalTxtBytes);
      // Write tampered bytes on disk while DB records original SHA-256
      writeObj(objKeys.corruptTxt, Buffer.from('TAMPERED-DISK-BYTES', 'utf8'));
      writeObj(objKeys.encPdf, encPdfBytes);

      await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantA, name: 'DataPlane Org A', slug: tenantA })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: ownerA,
              tenant_id: tenantA,
              email: 'owner@dpa.test',
              display_name: 'Owner A',
              role: 'sys_admin',
              user_type: 'member',
            },
            {
              id: viewerA,
              tenant_id: tenantA,
              email: 'viewer@dpa.test',
              display_name: 'Viewer A',
              role: 'member',
              user_type: 'member',
            },
          ])
          .execute();

        const fld = await createFolder(tx, {
          tenantId: tenantA,
          actorId: ownerA,
          actorEmail: 'owner@dpa.test',
          parentId: null,
          name: 'DPDocs',
          classification: 'internal',
        });
        folderId = fld.folderId;

        viewerPermId = crypto.randomUUID();
        await tx
          .insertInto('permissions')
          .values({
            id: viewerPermId,
            tenant_id: tenantA,
            target_type: 'folder',
            target_id: folderId,
            grantee_type: 'user',
            grantee_id: viewerA,
            role: 'viewer',
            granted_by: ownerA,
          })
          .execute();

        const seedFiles = [
          {
            id: cleanPdfId,
            name: 'board.pdf',
            ext: 'pdf',
            mime: 'application/pdf',
            cls: 'confidential' as const,
            key: objKeys.cleanPdf,
            bytes: cleanPdfBytes,
          },
          {
            id: piiTxtId,
            name: 'pii.txt',
            ext: 'txt',
            mime: 'text/plain',
            cls: 'confidential' as const,
            key: objKeys.piiTxt,
            bytes: piiTxtBytes,
          },
          {
            id: opaqueBinId,
            name: 'blob.bin',
            ext: 'bin',
            mime: 'application/octet-stream',
            cls: 'confidential' as const,
            key: objKeys.opaqueBin,
            bytes: opaqueBinBytes,
          },
          {
            id: internalTxtId,
            name: 'memo.txt',
            ext: 'txt',
            mime: 'text/plain',
            cls: 'internal' as const,
            key: objKeys.internalTxt,
            bytes: internalTxtBytes,
          },
          {
            id: corruptTxtId,
            name: 'corrupt.txt',
            ext: 'txt',
            mime: 'text/plain',
            cls: 'internal' as const,
            key: objKeys.corruptTxt,
            bytes: corruptTxtBytes,
          },
          {
            id: encPdfId,
            name: 'encrypted.pdf',
            ext: 'pdf',
            mime: 'application/pdf',
            cls: 'confidential' as const,
            key: objKeys.encPdf,
            bytes: encPdfBytes,
          },
        ];

        await tx
          .insertInto('files')
          .values(
            seedFiles.map((f) => ({
              id: f.id,
              tenant_id: tenantA,
              folder_id: folderId,
              name: f.name,
              extension: f.ext,
              mime_type: f.mime,
              size_bytes: String(f.bytes.length),
              upload_state: 'active' as const,
              classification: f.cls,
              current_version_id: null,
              version: '1',
              created_by: ownerA,
              updated_by: ownerA,
              deleted_at: null,
            }))
          )
          .execute();

        await tx
          .insertInto('file_objects')
          .values(
            seedFiles.map((f) => ({
              tenant_id: tenantA,
              file_id: f.id,
              file_version: '1',
              object_key: f.key,
              content_sha256: sha256Hex(f.bytes),
              size_bytes: String(f.bytes.length),
              created_by: ownerA,
            }))
          )
          .execute();

        await tx
          .insertInto('file_share_grants')
          .values({
            id: shareGrantId,
            tenant_id: tenantA,
            file_id: internalTxtId,
            scope: 'internal_link',
            granted_by: ownerA,
            approved_by: ownerA,
            operation_id: crypto.randomUUID(),
            expires_at: null,
            revoked_at: null,
          })
          .execute();
      });

      await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantB, name: 'DataPlane Org B', slug: tenantB })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: adminB,
            tenant_id: tenantB,
            email: 'admin@dpb.test',
            display_name: 'Admin B',
            role: 'sys_admin',
            user_type: 'member',
          })
          .execute();
      });

      const gwPort = await getFreePort();
      const gwBaseUrl = `http://127.0.0.1:${gwPort}`;
      const cpPort = await getFreePort();
      const cpBaseUrl = `http://127.0.0.1:${cpPort}`;

      const app = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
        dataPlane: {
          gatewayBaseUrl: gwBaseUrl,
          ticketSecret: TICKET_SECRET,
          internalToken: INTERNAL_TOKEN,
          ticketTtlSeconds: 60,
        },
      });

      const cpServer = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: cpPort });
      let gwProc: ChildProcess | null = null;

      try {
        await waitForHealth(`${cpBaseUrl}/health`);

        // Cross-tenant FORCE RLS blocks tenantB from issuing ticket for tenantA file
        const crossRes = await fetch(`${cpBaseUrl}/v1/oltp/files/${cleanPdfId}/delivery-ticket`, {
          method: 'POST',
          headers: headersFor(tenantB, adminB),
          body: JSON.stringify({ intent: 'preview' }),
        });
        expect(crossRes.status).toBe(404);

        // Internal reauthz endpoint rejects invalid/missing bearer token (401)
        const unauthReauthz = await fetch(`${cpBaseUrl}/v1/oltp/internal/delivery/reauthorize`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        });
        expect(unauthReauthz.status).toBe(401);

        // Helper to issue tickets via Control Plane
        const issueTicket = async (
          userId: string,
          fileId: string,
          intent: 'preview' | 'download',
          extra?: { shareGrantId?: string; ttlSeconds?: number }
        ) => {
          const res = await fetch(`${cpBaseUrl}/v1/oltp/files/${fileId}/delivery-ticket`, {
            method: 'POST',
            headers: headersFor(tenantA, userId),
            body: JSON.stringify({ intent, ...(extra ?? {}) }),
          });
          expect(res.status, `issueTicket ${userId} ${fileId} ${intent}`).toBe(201);
          return (await res.json()) as { ticket: string; gatewayUrl: string };
        };

        if (!HAS_GW_BIN && process.env.REQUIRE_DATA_PLANE_GATEWAY_E2E === '1') {
          throw new Error(
            `REQUIRE_DATA_PLANE_GATEWAY_E2E=1 but compiled Rust gateway binary was not found at ${GW_BIN}`
          );
        }

        if (!HAS_GW_BIN) {
          // When Rust gateway binary is not built (e.g. Node-only oltp-ci job), verify the
          // Control Plane reauthorize endpoint contract, live revocation, epoch check, and outbox directly.
          const callReauthz = async (ticketPayload: {
            jti: string;
            fileId: string;
            fileVersion: string;
            authzEpoch: string;
            intent: 'preview' | 'download';
            shareGrantId?: string;
          }) =>
            fetch(`${cpBaseUrl}/v1/oltp/internal/delivery/reauthorize`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${INTERNAL_TOKEN}`,
              },
              body: JSON.stringify({
                ticketJti: ticketPayload.jti,
                tenantId: tenantA,
                actorId: viewerA,
                fileId: ticketPayload.fileId,
                fileVersion: ticketPayload.fileVersion,
                authzEpoch: ticketPayload.authzEpoch,
                intent: ticketPayload.intent,
                shareGrantId: ticketPayload.shareGrantId ?? null,
              }),
            });

          const beforeIssuePdfSecs = Math.floor(Date.now() / 1000);
          const tPdf = await issueTicket(viewerA, cleanPdfId, 'preview', { ttlSeconds: 300 });
          const tPdfDecoded = (await (async () => {
            const p = tPdf.ticket.split('.')[1]!;
            return JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) as {
              jti: string;
              fileId: string;
              fileVersion: string;
              authzEpoch: string;
              intent: 'preview' | 'download';
              exp: number;
            };
          })());
          // M-1: caller ttlSeconds (300) must be clamped to configured ticketTtlSeconds (60).
          const tPdfTtlRemaining = tPdfDecoded.exp - beforeIssuePdfSecs;
          expect(tPdfTtlRemaining).toBeGreaterThan(0);
          expect(tPdfTtlRemaining).toBeLessThanOrEqual(60);
          const allowPdf = await callReauthz(tPdfDecoded);
          expect(allowPdf.status).toBe(200);
          const allowPdfBody = (await allowPdf.json()) as {
            allowed: boolean;
            inspectionProfile: string;
            watermarkRequired: boolean;
          };
          expect(allowPdfBody.allowed).toBe(true);
          expect(allowPdfBody.inspectionProfile).toBe('required');
          expect(allowPdfBody.watermarkRequired).toBe(true);

          // C-1: confidential PDF with intent='download' must also enforce watermarkRequired.
          const tPdfDl = await issueTicket(ownerA, cleanPdfId, 'download');
          const tPdfDlDecoded = JSON.parse(
            Buffer.from(tPdfDl.ticket.split('.')[1]!, 'base64url').toString('utf8')
          ) as {
            jti: string;
            fileId: string;
            fileVersion: string;
            authzEpoch: string;
            intent: 'preview' | 'download';
          };
          const allowPdfDl = await fetch(`${cpBaseUrl}/v1/oltp/internal/delivery/reauthorize`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${INTERNAL_TOKEN}`,
            },
            body: JSON.stringify({
              ticketJti: tPdfDlDecoded.jti,
              tenantId: tenantA,
              actorId: ownerA,
              fileId: tPdfDlDecoded.fileId,
              fileVersion: tPdfDlDecoded.fileVersion,
              authzEpoch: tPdfDlDecoded.authzEpoch,
              intent: tPdfDlDecoded.intent,
              shareGrantId: null,
            }),
          });
          expect(allowPdfDl.status).toBe(200);
          expect(((await allowPdfDl.json()) as { watermarkRequired: boolean }).watermarkRequired).toBe(true);

          const tShare = await issueTicket(viewerA, internalTxtId, 'download', { shareGrantId });
          const tShareDecoded = JSON.parse(
            Buffer.from(tShare.ticket.split('.')[1]!, 'base64url').toString('utf8')
          ) as {
            jti: string;
            fileId: string;
            fileVersion: string;
            authzEpoch: string;
            intent: 'preview' | 'download';
            shareGrantId?: string;
          };
          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            await tx
              .updateTable('file_share_grants')
              .set({ revoked_at: new Date() })
              .where('tenant_id', '=', tenantA)
              .where('id', '=', shareGrantId)
              .execute();
          });
          expect((await callReauthz(tShareDecoded)).status).toBe(403);

          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            await tx
              .updateTable('tenants')
              .set({ authz_epoch: '99' })
              .where('id', '=', tenantA)
              .execute();
          });
          expect((await callReauthz(tPdfDecoded)).status).toBe(409);

          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            const rows = await tx
              .selectFrom('outbox_events')
              .selectAll()
              .where('tenant_id', '=', tenantA)
              .where('sink', '=', 'retraced')
              .where('event_type', 'in', [
                'delivery.ticket.issued',
                'delivery.reauthz.approved',
                'file.download',
                'file.viewed',
              ])
              .execute();
            expect(rows.length).toBeGreaterThanOrEqual(2);
            expect(rows.some((r) => r.event_type === 'delivery.reauthz.approved')).toBe(true);
            expect(rows.some((r) => r.event_type === 'file.download' || r.event_type === 'file.viewed')).toBe(false);
            for (const row of rows) {
              const built = buildRetracedEventPayload(row);
              expect(built.ok, row.event_type).toBe(true);
            }

            const deliveryAudits = await tx
              .selectFrom('audit_logs')
              .select(['action', 'status', 'metadata_json'])
              .where('tenant_id', '=', tenantA)
              .where('action', 'in', [
                'delivery.ticket.issued',
                'delivery.reauthz.allowed',
                'delivery.reauthz.denied',
              ])
              .execute();
            const actions = new Set(deliveryAudits.map((r) => r.action));
            expect(actions.has('delivery.ticket.issued')).toBe(true);
            expect(actions.has('delivery.reauthz.allowed')).toBe(true);
            expect(actions.has('delivery.reauthz.denied')).toBe(true);
          });
          return;
        }

        gwProc = spawn(GW_BIN, [], {
          env: {
            ...process.env,
            DATA_PLANE_BIND_ADDR: `127.0.0.1:${gwPort}`,
            DATA_PLANE_TICKET_SECRET: TICKET_SECRET,
            DATA_PLANE_INTERNAL_TOKEN: INTERNAL_TOKEN,
            DATA_PLANE_REAUTHZ_URL: `${cpBaseUrl}/v1/oltp/internal/delivery/reauthorize`,
            DATA_PLANE_OBJECT_STORE_DIR: objectDir,
            DATA_PLANE_REAUTHZ_TIMEOUT_MS: '3000',
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        await waitForHealth(`${gwBaseUrl}/health`);

        // 1. AC-19: Confidential PDF preview -> 200 watermarked + CSP + nosniff + exact delivered SHA-256
        const beforeCleanPdfIssueSecs = Math.floor(Date.now() / 1000);
        const tCleanPdf = await issueTicket(viewerA, cleanPdfId, 'preview', { ttlSeconds: 300 });
        const tCleanPdfPayload = JSON.parse(
          Buffer.from(tCleanPdf.ticket.split('.')[1]!, 'base64url').toString('utf8')
        ) as { exp: number };
        // M-1: caller ttlSeconds (300) must be clamped to configured ticketTtlSeconds (60).
        const tCleanPdfTtlRemaining = tCleanPdfPayload.exp - beforeCleanPdfIssueSecs;
        expect(tCleanPdfTtlRemaining).toBeGreaterThan(0);
        expect(tCleanPdfTtlRemaining).toBeLessThanOrEqual(60);
        const pdfResp = await fetch(tCleanPdf.gatewayUrl, {
          headers: { Authorization: `Bearer ${tCleanPdf.ticket}` },
        });
        expect(pdfResp.status).toBe(200);
        expect(pdfResp.headers.get('x-files-watermarked')).toBe('true');
        expect(pdfResp.headers.get('x-files-dlp-outcome')).toBe('allow');
        expect(pdfResp.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
        expect(pdfResp.headers.get('x-content-type-options')).toBe('nosniff');
        const pdfBuf = Buffer.from(await pdfResp.arrayBuffer());
        expect(pdfResp.headers.get('x-files-delivered-sha256')).toBe(sha256Hex(pdfBuf));
        expect(pdfBuf.toString('latin1')).toContain('viewer@dpa.test');

        // 2. Clean internal text download -> 200 unwatermarked, attachment, exact SHA-256
        const tInternal = await issueTicket(viewerA, internalTxtId, 'download');
        const dlResp = await fetch(tInternal.gatewayUrl, {
          headers: { Authorization: `Bearer ${tInternal.ticket}` },
        });
        expect(dlResp.status).toBe(200);
        expect(dlResp.headers.get('x-files-watermarked')).toBe('false');
        expect(dlResp.headers.get('content-disposition')).toContain('attachment;');
        const dlBuf = Buffer.from(await dlResp.arrayBuffer());
        expect(dlBuf).toEqual(internalTxtBytes);
        expect(dlResp.headers.get('x-files-source-sha256')).toBe(sha256Hex(internalTxtBytes));

        // 3. AC-16: Confidential file with Luhn credit card -> 403 DLP_BLOCKED, 0 bytes, zero raw digits
        const tPii = await issueTicket(viewerA, piiTxtId, 'preview');
        const piiResp = await fetch(tPii.gatewayUrl, {
          headers: { Authorization: `Bearer ${tPii.ticket}` },
        });
        expect(piiResp.status).toBe(403);
        expect(piiResp.headers.get('x-files-dlp-outcome')).toBe('blocked');
        const piiBody = await piiResp.text();
        expect(piiBody).toContain('DLP_BLOCKED');
        expect(piiBody).not.toContain('4111');

        // 4. AC-16: Confidential opaque binary under required DLP -> 422 INSPECTION_REQUIRED_FAILED
        const tOpaque = await issueTicket(viewerA, opaqueBinId, 'preview');
        const opaqueResp = await fetch(tOpaque.gatewayUrl, {
          headers: { Authorization: `Bearer ${tOpaque.ticket}` },
        });
        expect(opaqueResp.status).toBe(422);
        expect(await opaqueResp.text()).toContain('INSPECTION_REQUIRED_FAILED');

        // 5. AC-18: Tampered ticket -> 401; corrupted object SHA-256 -> 502; encrypted PDF watermark -> 422
        const badTicketResp = await fetch(`${gwBaseUrl}/v1/delivery`, {
          headers: { Authorization: `Bearer ${tInternal.ticket}tamper` },
        });
        expect(badTicketResp.status).toBe(401);

        const tCorrupt = await issueTicket(viewerA, corruptTxtId, 'download');
        const corruptResp = await fetch(tCorrupt.gatewayUrl, {
          headers: { Authorization: `Bearer ${tCorrupt.ticket}` },
        });
        expect(corruptResp.status).toBe(502);
        expect(await corruptResp.text()).toContain('INTEGRITY_MISMATCH');

        const tEncPdf = await issueTicket(viewerA, encPdfId, 'preview');
        const encResp = await fetch(tEncPdf.gatewayUrl, {
          headers: { Authorization: `Bearer ${tEncPdf.ticket}` },
        });
        expect(encResp.status).toBe(422);

        // 6. AC-12: Share grant revoked AFTER ticket issuance -> 403 SHARE_GRANT_REVOKED
        const tShare = await issueTicket(viewerA, internalTxtId, 'download', { shareGrantId });
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .updateTable('file_share_grants')
            .set({ revoked_at: new Date() })
            .where('tenant_id', '=', tenantA)
            .where('id', '=', shareGrantId)
            .execute();
        });
        const revokedGrantResp = await fetch(tShare.gatewayUrl, {
          headers: { Authorization: `Bearer ${tShare.ticket}` },
        });
        expect(revokedGrantResp.status).toBe(403);
        expect(await revokedGrantResp.text()).toContain('SHARE_GRANT_REVOKED');

        // Also verify ticket issuance with a revoked shareGrantId is denied & audited
        const revokedTicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${internalTxtId}/delivery-ticket`,
          {
            method: 'POST',
            headers: headersFor(tenantA, viewerA),
            body: JSON.stringify({ intent: 'download', shareGrantId }),
          }
        );
        expect(revokedTicketRes.status).toBe(403);
        expect(await revokedTicketRes.text()).toContain('SHARE_GRANT_REVOKED');

        // Also verify missing item.download capability (previewer role) is denied & audited
        const previewOnlyId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('users')
            .values({
              id: previewOnlyId,
              tenant_id: tenantA,
              email: 'previewer@dpa.test',
              display_name: 'Preview Only',
              role: 'member',
              user_type: 'member',
            })
            .execute();
          await tx
            .insertInto('permissions')
            .values({
              id: crypto.randomUUID(),
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: previewOnlyId,
              role: 'previewer',
              granted_by: ownerA,
            })
            .execute();
        });
        const missingCapTicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${internalTxtId}/delivery-ticket`,
          {
            method: 'POST',
            headers: headersFor(tenantA, previewOnlyId),
            body: JSON.stringify({ intent: 'download' }),
          }
        );
        expect(missingCapTicketRes.status).toBe(403);
        expect(await missingCapTicketRes.text()).toContain('FORBIDDEN');

        // 7. AC-12: Tenant authz_epoch changed AFTER ticket issuance -> 409 AUTHZ_EPOCH_STALE
        const tEpoch = await issueTicket(viewerA, internalTxtId, 'download');
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .updateTable('tenants')
            .set({ authz_epoch: '99' })
            .where('id', '=', tenantA)
            .execute();
        });
        const staleEpochResp = await fetch(tEpoch.gatewayUrl, {
          headers: { Authorization: `Bearer ${tEpoch.ticket}` },
        });
        expect(staleEpochResp.status).toBe(409);
        expect(await staleEpochResp.text()).toContain('AUTHZ_EPOCH_STALE');

        // 8. AC-12: Permission revoked AFTER ticket issuance -> 403 FORBIDDEN
        const tPerm = await issueTicket(viewerA, internalTxtId, 'download');
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .deleteFrom('permissions')
            .where('tenant_id', '=', tenantA)
            .where('id', '=', viewerPermId)
            .execute();
        });
        const revokedPermResp = await fetch(tPerm.gatewayUrl, {
          headers: { Authorization: `Bearer ${tPerm.ticket}` },
        });
        expect(revokedPermResp.status).toBe(403);
        expect(await revokedPermResp.text()).toContain('FORBIDDEN');

        // Verify all delivery outbox events distinguish pre-delivery reauthz from completed delivery
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          const rows = await tx
            .selectFrom('outbox_events')
            .selectAll()
            .where('tenant_id', '=', tenantA)
            .where('sink', '=', 'retraced')
            .where('event_type', 'in', [
              'delivery.ticket.issued',
              'delivery.reauthz.approved',
              'file.download',
              'file.viewed',
            ])
            .execute();
          expect(rows.length).toBeGreaterThanOrEqual(3);
          expect(rows.some((r) => r.event_type === 'delivery.reauthz.approved')).toBe(true);
          expect(
            rows.some((r) => r.event_type === 'file.download' || r.event_type === 'file.viewed')
          ).toBe(false);
          for (const row of rows) {
            const built = buildRetracedEventPayload(row);
            expect(built.ok, row.event_type).toBe(true);
            if (built.ok) {
              expect(built.payload.actor.id, row.event_type).toBe(viewerA);
            }
          }
        });

        // 8a-ii. C-1: Confidential PDF download -> 200 watermarked (placed after viewerA-only outbox check).
        const tCleanPdfDl = await issueTicket(ownerA, cleanPdfId, 'download');
        const pdfDlResp = await fetch(tCleanPdfDl.gatewayUrl, {
          headers: { Authorization: `Bearer ${tCleanPdfDl.ticket}` },
        });
        expect(pdfDlResp.status).toBe(200);
        expect(pdfDlResp.headers.get('x-files-watermarked')).toBe('true');
        const pdfDlBuf = Buffer.from(await pdfDlResp.arrayBuffer());
        expect(pdfDlBuf.toString('latin1')).toContain('owner@dpa.test');

        // 8b. Active blocking DLP rule exceeding 120-char gateway limit fails closed (422 UNSUPPORTED_DLP_RULE)
        const overlongRuleId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('dlp_rules')
            .values({
              id: overlongRuleId,
              tenant_id: tenantA,
              name: 'Overlong blocking pattern',
              pattern: 'x'.repeat(150),
              action: 'block',
              severity: 'high',
              enabled: true,
              owner_id: ownerA,
              deleted_at: null,
            })
            .execute();
        });
        try {
          const tOwner = await issueTicket(ownerA, cleanPdfId, 'download');
          const blockedRuleResp = await fetch(tOwner.gatewayUrl, {
            headers: { Authorization: `Bearer ${tOwner.ticket}` },
          });
          expect(blockedRuleResp.status).toBe(422);
          expect(await blockedRuleResp.text()).toContain('UNSUPPORTED_DLP_RULE');
        } finally {
          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            await tx.deleteFrom('dlp_rules').where('id', '=', overlongRuleId).execute();
          });
        }

        // 8b-ii. Active blocking DLP rule with significant trailing whitespace must NOT be trimmed
        const wsRuleId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('dlp_rules')
            .values({
              id: wsRuleId,
              tenant_id: tenantA,
              name: 'Significant trailing space rule',
              pattern: 'secret| ',
              action: 'block',
              severity: 'high',
              enabled: true,
              owner_id: ownerA,
              deleted_at: null,
            })
            .execute();
        });
        try {
          const tOwnerClean = await issueTicket(ownerA, cleanPdfId, 'download');
          const cleanWithWsRuleResp = await fetch(tOwnerClean.gatewayUrl, {
            headers: { Authorization: `Bearer ${tOwnerClean.ticket}` },
          });
          // Trailing space in 'secret| ' is preserved (valid regex, never rejected as empty-match 422)
          // and matches spaces in cleanPdf text -> 403 DLP_BLOCKED.
          expect(cleanWithWsRuleResp.status).toBe(403);
          expect(await cleanWithWsRuleResp.text()).toContain('DLP_BLOCKED');
        } finally {
          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            await tx.deleteFrom('dlp_rules').where('id', '=', wsRuleId).execute();
          });
        }

        // 8c. Guest with stored sys_admin role must NOT receive quarantine-preview admin exception
        const guestAdminId = crypto.randomUUID();
        const guestPermId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('users')
            .values({
              id: guestAdminId,
              tenant_id: tenantA,
              email: 'guest-admin@dpa.test',
              display_name: 'Guest Admin',
              role: 'sys_admin',
              user_type: 'guest',
            })
            .execute();
          await tx
            .insertInto('permissions')
            .values({
              id: guestPermId,
              tenant_id: tenantA,
              target_type: 'folder',
              target_id: folderId,
              grantee_type: 'user',
              grantee_id: guestAdminId,
              role: 'viewer',
              granted_by: ownerA,
            })
            .execute();
        });
        const tGuestPreQuarantine = await issueTicket(guestAdminId, cleanPdfId, 'preview');
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('file_tags')
            .values({
              tenant_id: tenantA,
              file_id: cleanPdfId,
              tag: 'quarantined',
              applied_by: ownerA,
              operation_id: null,
            })
            .execute();
        });
        try {
          const guestIssueRes = await fetch(
            `${cpBaseUrl}/v1/oltp/files/${cleanPdfId}/delivery-ticket`,
            {
              method: 'POST',
              headers: headersFor(tenantA, guestAdminId),
              body: JSON.stringify({ intent: 'preview' }),
            }
          );
          expect(guestIssueRes.status).toBe(403);
          expect(await guestIssueRes.text()).toContain('FILE_QUARANTINED');

          const guestReauthzRes = await fetch(tGuestPreQuarantine.gatewayUrl, {
            headers: { Authorization: `Bearer ${tGuestPreQuarantine.ticket}` },
          });
          expect(guestReauthzRes.status).toBe(403);
          expect(await guestReauthzRes.text()).toContain('FILE_QUARANTINED');

          // Verify all delivery audit_logs rows persisted (ticket issued/denied x3, reauthz allowed/denied)
          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            const rows = await tx
              .selectFrom('audit_logs')
              .select(['action', 'status', 'metadata_json'])
              .where('tenant_id', '=', tenantA)
              .where('action', 'in', [
                'delivery.ticket.issued',
                'delivery.ticket.denied',
                'delivery.reauthz.allowed',
                'delivery.reauthz.denied',
              ])
              .execute();
            const actions = new Set(rows.map((r) => r.action));
            expect(actions.has('delivery.ticket.issued')).toBe(true);
            expect(actions.has('delivery.ticket.denied')).toBe(true);
            expect(actions.has('delivery.reauthz.allowed')).toBe(true);
            expect(actions.has('delivery.reauthz.denied')).toBe(true);
            const denyReasons = new Set(
              rows
                .filter((r) => r.action === 'delivery.ticket.denied')
                .map((r) => (r.metadata_json as { reason?: string } | null)?.reason)
            );
            expect(denyReasons.has('missing_item.download')).toBe(true);
            expect(denyReasons.has('file_quarantined')).toBe(true);
            expect(denyReasons.has('share_grant_revoked')).toBe(true);
          });
        } finally {
          await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
            await tx
              .deleteFrom('file_tags')
              .where('tenant_id', '=', tenantA)
              .where('file_id', '=', cleanPdfId)
              .where('tag', '=', 'quarantined')
              .execute();
          });
        }

        // 8d. C-1: API-token delivery ticket through live Rust Data Plane Gateway (200 OK -> move out of scope -> 403 TOKEN_REVOKED_OR_OUT_OF_SCOPE)
        let scopedFolderId = '';
        let otherFolderId = '';
        let apiTokFileId = '';
        const apiTokPdf = buildMinimalPdf('API Token Gateway Delivery');
        const apiTokPdfSha = sha256Hex(apiTokPdf);
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          const sf = await createFolder(tx, {
            tenantId: tenantA,
            actorId: ownerA,
            name: `ApiTokScoped-${crypto.randomUUID().slice(0, 6)}`,
            parentId: null,
            idempotencyKey: `apitok-sf-${crypto.randomUUID()}`,
          });
          scopedFolderId = sf.folderId;
          const of = await createFolder(tx, {
            tenantId: tenantA,
            actorId: ownerA,
            name: `ApiTokOther-${crypto.randomUUID().slice(0, 6)}`,
            parentId: null,
            idempotencyKey: `apitok-of-${crypto.randomUUID()}`,
          });
          otherFolderId = of.folderId;
          apiTokFileId = crypto.randomUUID();
          const objKey = `${tenantA}/${apiTokFileId}/v1.pdf`;
          const fullObjPath = path.join(objectDir, objKey);
          fs.mkdirSync(path.dirname(fullObjPath), { recursive: true });
          fs.writeFileSync(fullObjPath, apiTokPdf);
          await tx
            .insertInto('files')
            .values({
              id: apiTokFileId,
              tenant_id: tenantA,
              folder_id: scopedFolderId,
              name: 'api-token-delivery.pdf',
              extension: 'pdf',
              mime_type: 'application/pdf',
              size_bytes: String(apiTokPdf.byteLength),
              classification: 'internal',
              upload_state: 'active',
              version: '1',
              created_by: ownerA,
              updated_by: ownerA,
            })
            .execute();
          await tx
            .insertInto('file_objects')
            .values({
              tenant_id: tenantA,
              file_id: apiTokFileId,
              file_version: '1',
              object_key: objKey,
              content_sha256: apiTokPdfSha,
              size_bytes: String(apiTokPdf.byteLength),
              created_by: ownerA,
            })
            .execute();
        });

        const mintTokRes = await fetch(`${cpBaseUrl}/v1/oltp/api-tokens`, {
          method: 'POST',
          headers: { ...headersFor(tenantA, ownerA), 'Idempotency-Key': `tok-${crypto.randomUUID()}` },
          body: JSON.stringify({
            name: 'Live Gateway Delivery Token',
            scopes: ['files:content:read'],
            folderIds: [scopedFolderId],
            includeSubfolders: false,
            expiresInDays: 7,
          }),
        });
        expect(mintTokRes.status).toBe(201);
        const mintTokJson = (await mintTokRes.json()) as { token: string };

        const apiTicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${apiTokFileId}/delivery-ticket`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${mintTokJson.token}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ intent: 'download' }),
          }
        );
        expect(apiTicketRes.status).toBe(201);
        const apiTicket = (await apiTicketRes.json()) as {
          ticket: string;
          gatewayUrl: string;
        };

        const apiGwOk = await fetch(apiTicket.gatewayUrl, {
          headers: { Authorization: `Bearer ${apiTicket.ticket}` },
        });
        expect(apiGwOk.status).toBe(200);
        const apiGwBytes = Buffer.from(await apiGwOk.arrayBuffer());
        expect(sha256Hex(apiGwBytes)).toBe(apiTokPdfSha);

        // Move file out of scopedFolderId -> permission_epoch is unchanged, yet live Rust Gateway reauthz MUST refuse via apiTokenId
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .updateTable('files')
            .set({ folder_id: otherFolderId })
            .where('tenant_id', '=', tenantA)
            .where('id', '=', apiTokFileId)
            .execute();
        });
        const apiGwMoved = await fetch(apiTicket.gatewayUrl, {
          headers: { Authorization: `Bearer ${apiTicket.ticket}` },
        });
        expect(apiGwMoved.status).toBe(403);
        expect(await apiGwMoved.text()).toContain('TOKEN_REVOKED_OR_OUT_OF_SCOPE');

        // 8e. Issue #2: Pinned historical versionId delivery through live Rust Data Plane Gateway
        const histFileId = crypto.randomUUID();
        const histV1Id = crypto.randomUUID();
        const histV2Id = crypto.randomUUID();
        const histV1Pdf = buildMinimalPdf('Pinned Historical Version 1');
        const histV2Txt = Buffer.from('Latest Active Version 2 plain text');
        const histV1Sha = sha256Hex(histV1Pdf);
        const histV2Sha = sha256Hex(histV2Txt);
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          const v1Key = `${tenantA}/${histFileId}/v1.pdf`;
          const v2Key = `${tenantA}/${histFileId}/v2.txt`;
          for (const [key, data] of [
            [v1Key, histV1Pdf],
            [v2Key, histV2Txt],
          ] as const) {
            const p = path.join(objectDir, key);
            fs.mkdirSync(path.dirname(p), { recursive: true });
            fs.writeFileSync(p, data);
          }
          await tx
            .insertInto('files')
            .values({
              id: histFileId,
              tenant_id: tenantA,
              folder_id: folderId,
              name: 'pinned-history.pdf',
              extension: 'pdf',
              mime_type: 'text/plain',
              size_bytes: String(histV2Txt.byteLength),
              classification: 'internal',
              upload_state: 'active',
              current_version_id: histV2Id,
              version: '2',
              created_by: ownerA,
              updated_by: ownerA,
            })
            .execute();
          await tx
            .insertInto('file_objects')
            .values([
              {
                tenant_id: tenantA,
                file_id: histFileId,
                file_version: '1',
                version_id: histV1Id,
                mime_type: 'application/pdf',
                object_key: v1Key,
                content_sha256: histV1Sha,
                size_bytes: String(histV1Pdf.byteLength),
                created_by: ownerA,
              },
              {
                tenant_id: tenantA,
                file_id: histFileId,
                file_version: '2',
                version_id: histV2Id,
                mime_type: 'text/plain',
                object_key: v2Key,
                content_sha256: histV2Sha,
                size_bytes: String(histV2Txt.byteLength),
                created_by: ownerA,
              },
            ])
            .execute();
        });

        const v1TicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${histFileId}/delivery-ticket`,
          {
            method: 'POST',
            headers: headersFor(tenantA, ownerA),
            body: JSON.stringify({ intent: 'download', versionId: histV1Id }),
          }
        );
        expect(v1TicketRes.status).toBe(201);
        const v1Ticket = (await v1TicketRes.json()) as { ticket: string; gatewayUrl: string };
        const v1GwRes = await fetch(v1Ticket.gatewayUrl, {
          headers: { Authorization: `Bearer ${v1Ticket.ticket}` },
        });
        const v1GwBody = Buffer.from(await v1GwRes.arrayBuffer());
        expect(v1GwRes.status, `v1GwRes body: ${v1GwBody.toString('utf8')}`).toBe(200);
        // M-1 & M-2: Rust Gateway verifies pinnedVersionId binding AND serves v1's original application/pdf MIME
        expect(v1GwRes.headers.get('content-type')).toContain('application/pdf');
        expect(sha256Hex(v1GwBody)).toBe(histV1Sha);

        // Cross-file versionId (histV1Id on apiTokFileId) -> 404 FILE_VERSION_NOT_FOUND
        const crossFileTicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${apiTokFileId}/delivery-ticket`,
          {
            method: 'POST',
            headers: headersFor(tenantA, ownerA),
            body: JSON.stringify({ intent: 'download', versionId: histV1Id }),
          }
        );
        expect(crossFileTicketRes.status).toBe(404);
        expect(await crossFileTicketRes.text()).toContain('FILE_VERSION_NOT_FOUND');

        const missingVersionTicketRes = await fetch(
          `${cpBaseUrl}/v1/oltp/files/${histFileId}/delivery-ticket`,
          {
            method: 'POST',
            headers: headersFor(tenantA, ownerA),
            body: JSON.stringify({ intent: 'download', versionId: crypto.randomUUID() }),
          }
        );
        expect(missingVersionTicketRes.status).toBe(404);
        expect(await missingVersionTicketRes.text()).toContain('FILE_VERSION_NOT_FOUND');

        // 9. AC-19: Shut down Control Plane -> Rust Gateway fails closed with 503 REAUTHZ_UNAVAILABLE
        await new Promise<void>((resolve) => cpServer.close(() => resolve()));
        const cpDownResp = await fetch(tPerm.gatewayUrl, {
          headers: { Authorization: `Bearer ${tPerm.ticket}` },
        });
        expect(cpDownResp.status).toBe(503);
        expect(await cpDownResp.text()).toContain('REAUTHZ_UNAVAILABLE');
      } finally {
        if (gwProc && !gwProc.killed) {
          gwProc.kill('SIGTERM');
          await new Promise<void>((resolve) => gwProc!.once('exit', () => resolve()));
        }
        if (cpServer.listening) {
          await new Promise<void>((resolve) => cpServer.close(() => resolve()));
        }
      }
    });

    it('Issue #51 Batch A: rejects invalid internal bearer token, unauthorized issueDeliveryTicket, and suspended reauthorizeDelivery', async () => {
      const tenantId = `tenant-dp-ba-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = `u-dp-ba-owner-${crypto.randomUUID().slice(0, 6)}`;
      const outsiderId = `u-dp-ba-out-${crypto.randomUUID().slice(0, 6)}`;
      const fileId = crypto.randomUUID();

      await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
        await tx.insertInto('tenants').values({ id: tenantId, name: 'DP Batch A', slug: tenantId }).execute();
        await tx
          .insertInto('users')
          .values([
            { id: ownerId, tenant_id: tenantId, email: 'owner@dpba.test', display_name: 'Owner', role: 'sys_admin' },
            { id: outsiderId, tenant_id: tenantId, email: 'out@dpba.test', display_name: 'Outsider', role: 'member' },
          ])
          .execute();
        const folder = await createFolder(tx, {
          tenantId,
          actorId: ownerId,
          actorEmail: 'owner@dpba.test',
          parentId: null,
          name: 'DPBatchA',
        });
        await tx
          .insertInto('files')
          .values({
            id: fileId,
            tenant_id: tenantId,
            folder_id: folder.folderId,
            name: 'secret.txt',
            extension: 'txt',
            mime_type: 'text/plain',
            size_bytes: '12',
            classification: 'internal',
            upload_state: 'active',
            version: '1',
            created_by: ownerId,
            updated_by: ownerId,
          })
          .execute();
      });

      const app = createOltpApp({
        db: appDbHandle.db,
        allowTestHeaderAuth: true,
        dataPlane: {
          gatewayBaseUrl: 'http://127.0.0.1:18080',
          ticketSecret: TICKET_SECRET,
          internalToken: INTERNAL_TOKEN,
        },
      });

      // app.ts:660 — missing or wrong internal bearer token -> 401 UNAUTHORIZED
      const missingTokRes = await app.request('/v1/oltp/internal/delivery/reauthorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      expect(missingTokRes.status).toBe(401);
      expect(((await missingTokRes.json()) as { code?: string }).code).toBe('UNAUTHORIZED');

      const wrongTokRes = await app.request('/v1/oltp/internal/delivery/reauthorize', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${'x'.repeat(INTERNAL_TOKEN.length)}`,
        },
        body: JSON.stringify({}),
      });
      expect(wrongTokRes.status).toBe(401);
      expect(((await wrongTokRes.json()) as { code?: string }).code).toBe('UNAUTHORIZED');

      // delivery-repository.ts:215 — user with no ACL on file gets 404 FILE_NOT_FOUND
      await expect(
        withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          issueDeliveryTicket(
            tx,
            {
              id: outsiderId,
              tenantId,
              email: 'out@dpba.test',
              role: 'member',
              userType: 'member',
              status: 'active',
            },
            {
              fileId,
              intent: 'download',
              ticketSecret: TICKET_SECRET,
              gatewayBaseUrl: 'http://127.0.0.1:18080',
            }
          )
        )
      ).rejects.toMatchObject({ status: 404, code: 'FILE_NOT_FOUND' });

      // delivery-repository.ts:477 — suspended user rejected by reauthorizeDelivery with USER_INACTIVE
      await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        tx
          .updateTable('users')
          .set({ status: 'suspended' })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', ownerId)
          .execute()
      );
      const suspendedReauthz = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
        reauthorizeDelivery(tx, {
          ticketJti: crypto.randomUUID(),
          tenantId,
          actorId: ownerId,
          fileId,
          fileVersion: '1',
          authzEpoch: '1:1',
          intent: 'download',
        })
      );
      expect(suspendedReauthz).toMatchObject({
        allowed: false,
        status: 403,
        code: 'USER_INACTIVE',
      });
    });
  }
);
