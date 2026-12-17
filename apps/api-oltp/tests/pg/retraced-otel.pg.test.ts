import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  PeriodicExportingMetricReader,
} from '@opentelemetry/sdk-metrics';
import { sql } from 'kysely';
import { Pool } from 'pg';
import { PgBoss } from 'pg-boss';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createOltpTelemetry } from '../../src/observability/otel.js';
import {
  createRetracedPublisher,
  deduplicateRetracedEvents,
  retracedTargetIdOf,
} from '../../src/observability/retraced-publisher.js';
import {
  getOutboxBacklogStats,
  redriveDeadLetterEvent,
} from '../../src/outbox/outbox-service.js';
import { OutboxWorker } from '../../src/outbox/outbox-worker.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_observability';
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

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function readReqBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

interface RetracedStubState {
  mode: 'ok' | 'down_503' | 'hang' | 'rate_limit_300';
  dedupMode: 'idempotency_key' | 'append_only';
  enforceViewerTtl: boolean;
  expectedToken: string;
  receivedRawRequests: number;
  storedEvents: Array<Record<string, unknown>>;
  storedByExternalId: Map<string, Record<string, unknown>>;
  viewerTokenRequests: Array<{ query: string; auth: string | undefined }>;
  server: http.Server;
  baseUrl: string;
  close(): Promise<void>;
}

async function startRetracedStub(expectedToken: string): Promise<RetracedStubState> {
  const storedEvents: Array<Record<string, unknown>> = [];
  const storedByExternalId = new Map<string, Record<string, unknown>>();
  const storedByIdemKey = new Map<string, Record<string, unknown>>();
  const viewerTokenRequests: Array<{ query: string; auth: string | undefined }> = [];

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (stub.mode === 'down_503') {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'retraced maintenance' }));
      return;
    }
    if (stub.mode === 'rate_limit_300') {
      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': '300',
      });
      res.end(JSON.stringify({ error: 'rate limited' }));
      return;
    }
    if (stub.mode === 'hang') {
      // Never respond until client timeout aborts socket.
      return;
    }

    if (req.headers.authorization !== `token=${stub.expectedToken}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    if (req.method === 'POST' && urlObj.pathname.endsWith('/event')) {
      stub.receivedRawRequests += 1;
      const bodyText = await readReqBody(req);
      const parsed = JSON.parse(bodyText) as Record<string, unknown>;
      const externalId = String(parsed.external_id ?? '');
      const idemKeyHeader = req.headers['idempotency-key'];
      const idemKey = typeof idemKeyHeader === 'string' ? idemKeyHeader : '';

      if (stub.dedupMode === 'idempotency_key' && idemKey && storedByIdemKey.has(idemKey)) {
        res.writeHead(409, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'duplicate idempotency-key', idempotencyKey: idemKey }));
        return;
      }

      const receiptId = crypto.randomBytes(16).toString('hex');
      const receiptHash = crypto.createHash('sha256').update(bodyText).digest('hex');
      const record = {
        ...parsed,
        id: receiptId,
        received: new Date().toISOString(),
        receiptId,
        receiptHash,
      };
      storedEvents.push(record);
      storedByExternalId.set(externalId, record);
      if (idemKey) {
        storedByIdemKey.set(idemKey, record);
      }

      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: receiptId, hash: receiptHash }));
      return;
    }

    if (req.method === 'GET' && urlObj.pathname.endsWith('/viewertoken')) {
      viewerTokenRequests.push({
        query: urlObj.searchParams.toString(),
        auth: req.headers.authorization,
      });
      const requestedTtlRaw = urlObj.searchParams.get('ttl_seconds');
      const requestedTtl = requestedTtlRaw ? Number.parseInt(requestedTtlRaw, 10) : 120;
      const tokenPayload: Record<string, unknown> = {
        token: `vt_${crypto.randomBytes(12).toString('hex')}`,
      };
      if (stub.enforceViewerTtl) {
        const effectiveTtl = Math.min(300, Math.max(30, requestedTtl || 120));
        tokenPayload.ttlSeconds = effectiveTtl;
        tokenPayload.expiresAt = new Date(Date.now() + effectiveTtl * 1000).toISOString();
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(tokenPayload));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  const stub: RetracedStubState = {
    mode: 'ok',
    dedupMode: 'idempotency_key',
    enforceViewerTtl: true,
    expectedToken,
    receivedRawRequests: 0,
    storedEvents,
    storedByExternalId,
    viewerTokenRequests,
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
  return stub;
}

interface OtlpCollectorStub {
  mode: 'ok' | 'hang' | 'error';
  tracePayloads: string[];
  metricPayloads: string[];
  server: http.Server;
  endpoint: string;
  close(): Promise<void>;
}

async function startOtlpCollectorStub(): Promise<OtlpCollectorStub> {
  const tracePayloads: string[] = [];
  const metricPayloads: string[] = [];

  const server = http.createServer(async (req, res) => {
    if (collector.mode === 'hang') {
      return;
    }
    if (collector.mode === 'error') {
      res.writeHead(503);
      res.end('collector unavailable');
      return;
    }

    const body = await readReqBody(req);
    if (req.url === '/v1/traces') {
      tracePayloads.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
      return;
    }
    if (req.url === '/v1/metrics') {
      metricPayloads.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  const collector: OtlpCollectorStub = {
    mode: 'ok',
    tracePayloads,
    metricPayloads,
    server,
    endpoint: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
  return collector;
}

describe.skipIf(!ADMIN_URL)(
  'Phase 2 Issue 2.4: Retraced Outbox Delivery, Immutable Audit Scope, & OpenTelemetry Separation',
  () => {
    let adminPool: Pool;
    let appUrl: string;
    let appDbHandle: OltpDbHandle;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      appUrl = buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD);
      appDbHandle = createOltpDb(appUrl, { max: 10 });
    });

    afterAll(async () => {
      await appDbHandle?.close();
      await adminPool?.end();
    });

    it('AC-27: preserves audit/outbox during Retraced outage, recovers with zero loss + delivered_ref, and deduplicates redelivery', async () => {
      const tenantId = `tenant-obs1-${crypto.randomBytes(4).toString('hex')}`;
      const adminId = 'u-obs1-admin';
      const pubToken = 'retraced_pub_secret_1';
      const stub = await startRetracedStub(pubToken);
      const boss = new PgBoss({
        connectionString: appUrl,
        migrate: false,
        createSchema: false,
        supervise: false,
      });
      await boss.start();

      try {
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .insertInto('tenants')
            .values({ id: tenantId, name: 'Obs1 Tenant', slug: tenantId })
            .execute();
          await tx
            .insertInto('tenant_policies')
            .values({ tenant_id: tenantId })
            .execute();
          await tx
            .insertInto('users')
            .values({
              id: adminId,
              tenant_id: tenantId,
              email: 'admin-secret@obs1.example.com',
              display_name: 'Obs1 Admin',
              role: 'sec_admin',
              user_type: 'member',
              status: 'active',
            })
            .execute();
        });

        const publisher = createRetracedPublisher({
          baseUrl: stub.baseUrl,
          projectId: 'files-oltp-proj',
          token: pubToken,
          timeoutMs: 1_500,
        });

        const app = createOltpApp({
          db: appDbHandle.db,
          boss,
          allowTestHeaderAuth: true,
          retracedPublisher: publisher,
        });

        // 1) Simulate Retraced outage (503).
        stub.mode = 'down_503';
        const res1 = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId, { 'X-Request-Id': 'corr-outage-1' }),
          body: JSON.stringify({ parentId: null, name: 'Audit Root', classification: 'confidential' }),
        });
        expect(res1.status).toBe(201);
        const created = (await res1.json()) as {
          folderId: string;
          operationId: string;
          outboxEventId: string;
        };

        const worker = new OutboxWorker({
          db: appDbHandle.db,
          boss,
          retryBackoffMs: 0,
          sinks: { retraced: publisher.asOutboxSink() },
        });

        const retryAttempt = await worker.processSingleDispatch({
          tenantId,
          outboxEventId: created.outboxEventId,
        });
        expect(retryAttempt).toBe('retried');

        // Backlog retains event + immutable scope snapshot while Retraced is down.
        const backlogWhileDown = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
          getOutboxBacklogStats(tx, tenantId, { sink: 'retraced' })
        );
        expect(backlogWhileDown.pendingCount).toBe(1);
        expect(backlogWhileDown.oldestPendingAgeMs).toBeGreaterThanOrEqual(0);
        expect(stub.storedByExternalId.size).toBe(0);

        // 2) Recover Retraced and deliver queued event.
        stub.mode = 'ok';
        const deliveredOutcome = await worker.processSingleDispatch({
          tenantId,
          outboxEventId: created.outboxEventId,
        });
        expect(deliveredOutcome).toBe('delivered');
        expect(stub.storedByExternalId.size).toBe(1);

        const storedEvent = stub.storedByExternalId.get(created.outboxEventId)!;
        expect(storedEvent.external_id).toBe(created.outboxEventId);
        expect((storedEvent.group as { id: string }).id).toBe(tenantId);
        expect(JSON.stringify(storedEvent)).not.toContain('admin-secret@obs1.example.com');
        expect(JSON.stringify(storedEvent)).not.toContain(pubToken);

        // DB confirms delivered_ref + correlation_id + scope_snapshot_json persisted.
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const outboxRow = await tx
            .selectFrom('outbox_events')
            .selectAll()
            .where('tenant_id', '=', tenantId)
            .where('id', '=', created.outboxEventId)
            .executeTakeFirstOrThrow();
          expect(outboxRow.status).toBe('delivered');
          expect(outboxRow.delivered_ref).toBe(storedEvent.receiptId);

          const auditRow = await tx
            .selectFrom('audit_logs')
            .selectAll()
            .where('tenant_id', '=', tenantId)
            .where('operation_id', '=', created.operationId)
            .executeTakeFirstOrThrow();
          expect(auditRow.correlation_id).toBe('corr-outage-1');
          expect(auditRow.scope_snapshot_json).toMatchObject({
            tenantId,
            targetType: 'folder',
            targetId: created.folderId,
            classification: 'confidential',
          });
        });

        // 3) Simulate duplicate resend under BOTH:
        //    (a) Idempotency-Key proxy (returns 409)
        //    (b) Append-only stock Retraced v1 (returns 201 with second raw record; reader deduplicates on fields.eventId)
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .updateTable('outbox_events')
            .set({ status: 'pending', lease_token: null, lease_expires_at: null })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', created.outboxEventId)
            .execute();
        });
        const dupOutcome = await worker.processSingleDispatch({
          tenantId,
          outboxEventId: created.outboxEventId,
        });
        expect(dupOutcome).toBe('delivered');
        expect(stub.receivedRawRequests).toBe(2);
        expect(stub.storedEvents).toHaveLength(1);

        stub.dedupMode = 'append_only';
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .updateTable('outbox_events')
            .set({ status: 'pending', lease_token: null, lease_expires_at: null })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', created.outboxEventId)
            .execute();
        });
        const appendDupOutcome = await worker.processSingleDispatch({
          tenantId,
          outboxEventId: created.outboxEventId,
        });
        expect(appendDupOutcome).toBe('delivered');
        expect(stub.storedEvents).toHaveLength(2);
        expect(deduplicateRetracedEvents(stub.storedEvents as never[])).toHaveLength(1);
        stub.dedupMode = 'idempotency_key';

        // 3b) Retry-After (300s) is respected as lower bound even when maxRetryBackoffMs is lower (5s).
        stub.mode = 'rate_limit_300';
        const res429 = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Retry After Folder' }),
        });
        expect(res429.status).toBe(201);
        const created429 = (await res429.json()) as { outboxEventId: string };
        const rateWorker = new OutboxWorker({
          db: appDbHandle.db,
          boss,
          retryBackoffMs: 100,
          maxRetryBackoffMs: 5_000,
          sinks: { retraced: publisher.asOutboxSink() },
        });
        const rateOutcome = await rateWorker.processSingleDispatch({
          tenantId,
          outboxEventId: created429.outboxEventId,
        });
        expect(rateOutcome).toBe('retried');
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const delayCheck = await sql<{ wait_seconds: string }>`
            SELECT EXTRACT(EPOCH FROM (available_at - now()))::text AS wait_seconds
              FROM outbox_events
             WHERE tenant_id = ${tenantId} AND id = ${created429.outboxEventId}
          `.execute(tx);
          expect(Number(delayCheck.rows[0]?.wait_seconds ?? 0)).toBeGreaterThan(280);
          await tx
            .updateTable('outbox_events')
            .set({ status: 'delivered', delivered_at: new Date() })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', created429.outboxEventId)
            .execute();
        });
        stub.mode = 'ok';

        // Verify redrive helper resets dead-letter cleanly if ever dead-lettered.
        const redrove = await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .updateTable('outbox_events')
            .set({ status: 'dead_letter' })
            .where('tenant_id', '=', tenantId)
            .where('id', '=', created.outboxEventId)
            .execute();
          return redriveDeadLetterEvent(tx, {
            tenantId,
            eventId: created.outboxEventId,
            actorId: adminId,
          });
        });
        expect(redrove).toBe(true);

        // 4) Folder move attributes real initiating actor (not 'system') in Retraced delivery.
        const moveRes = await app.request(`/v1/oltp/folders/${created.folderId}/move`, {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ targetParentId: null, expectedVersion: 1 }),
        });
        expect(moveRes.status).toBe(200);
        const moved = (await moveRes.json()) as { outboxEventId: string };
        await worker.processSingleDispatch({
          tenantId,
          outboxEventId: moved.outboxEventId,
        });
        const movedRetraced = stub.storedByExternalId.get(moved.outboxEventId)!;
        expect(movedRetraced.actor).toEqual({ id: adminId, name: adminId });

        // 5) Worker stop() while Retraced is hanging releases event to pending AND schedules
        // a replacement pg-boss dispatch job so restart drains cleanly.
        const resHang = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Release Requeue Folder' }),
        });
        expect(resHang.status).toBe(201);
        const hangCreated = (await resHang.json()) as { outboxEventId: string };

        stub.mode = 'hang';
        const releaseWorker = new OutboxWorker({
          db: appDbHandle.db,
          boss,
          leaseMs: 10_000,
          deliveryTimeoutMs: 5_000,
          pollingIntervalSeconds: 0.5,
          sinks: { retraced: publisher.asOutboxSink() },
        });
        await releaseWorker.start();
        // Wait for releaseWorker to pick up hangCreated into processing, then trigger stop().
        let pickedUp = false;
        for (let i = 0; i < 60; i += 1) {
          const processing = await withTenantTransaction(appDbHandle.db, tenantId, (tx) =>
            tx
              .selectFrom('outbox_events')
              .select('status')
              .where('tenant_id', '=', tenantId)
              .where('id', '=', hangCreated.outboxEventId)
              .executeTakeFirst()
          );
          if (processing?.status === 'processing') {
            pickedUp = true;
            break;
          }
          await sleep(50);
        }
        expect(pickedUp).toBe(true);
        await releaseWorker.stop();

        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const row = await tx
            .selectFrom('outbox_events')
            .select(['status', 'attempts'])
            .where('tenant_id', '=', tenantId)
            .where('id', '=', hangCreated.outboxEventId)
            .executeTakeFirstOrThrow();
          expect(row.status).toBe('pending');
          expect(row.attempts).toBe(0);
        });

        stub.mode = 'ok';
        const restartWorker = new OutboxWorker({
          db: appDbHandle.db,
          boss,
          pollingIntervalSeconds: 0.5,
          sinks: { retraced: publisher.asOutboxSink() },
        });
        await restartWorker.start();
        for (let i = 0; i < 40; i += 1) {
          if (stub.storedByExternalId.has(hangCreated.outboxEventId)) break;
          await sleep(100);
        }
        await restartWorker.stop();
        expect(stub.storedByExternalId.has(hangCreated.outboxEventId)).toBe(true);
      } finally {
        await boss.stop({ graceful: false });
        await stub.close();
      }
    });

    it('AC-27 / AC-29: enforces pre-defined capacity halt policy when Retraced backlog breaches threshold instead of dropping audit events', async () => {
      const tenantId = `tenant-cap-${crypto.randomBytes(4).toString('hex')}`;
      const adminId = 'u-cap-admin';
      const stub = await startRetracedStub('tok-cap');

      try {
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .insertInto('tenants')
            .values({ id: tenantId, name: 'Cap Tenant', slug: tenantId })
            .execute();
          await tx
            .insertInto('users')
            .values({
              id: adminId,
              tenant_id: tenantId,
              email: 'cap-admin@example.com',
              display_name: 'Cap Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            })
            .execute();
        });

        const app = createOltpApp({
          db: appDbHandle.db,
          allowTestHeaderAuth: true,
          auditCapacityPolicy: {
            maxPendingCount: 2,
            enforceWriteHalt: true,
          },
        });

        const r1 = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Cap-1' }),
        });
        expect(r1.status).toBe(201);

        const r2 = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Cap-2' }),
        });
        expect(r2.status).toBe(201);

        // 3rd mutation exceeds maxPendingCount=2 -> fails closed with 503 AUDIT_CAPACITY_HALT and rolls back folder insert!
        const r3 = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Cap-3-Halted' }),
        });
        expect(r3.status).toBe(503);
        const haltBody = (await r3.json()) as { code: string; haltReason: string };
        expect(haltBody.code).toBe('AUDIT_CAPACITY_HALT');
        expect(haltBody.haltReason).toBe('pending_limit');

        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const haltedFolder = await tx
            .selectFrom('folders')
            .select('id')
            .where('tenant_id', '=', tenantId)
            .where('name', '=', 'Cap-3-Halted')
            .executeTakeFirst();
          expect(haltedFolder).toBeUndefined();
        });
      } finally {
        await stub.close();
      }
    });

    it('AC-27: preserves immutable scope after target soft-deletion, isolates tenants, and revokes audit access immediately on role change/epoch bump', async () => {
      const tenantA = `tenant-view-a-${crypto.randomBytes(4).toString('hex')}`;
      const tenantB = `tenant-view-b-${crypto.randomBytes(4).toString('hex')}`;
      const secAdminA = 'u-sec-a';
      const memberA = 'u-mem-a';
      const secAdminB = 'u-sec-b';
      const stub = await startRetracedStub('tok-view');

      try {
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .insertInto('tenants')
            .values({ id: tenantA, name: 'View A', slug: tenantA })
            .execute();
          await tx
            .insertInto('users')
            .values([
              {
                id: secAdminA,
                tenant_id: tenantA,
                email: 'sec-a@example.com',
                display_name: 'Sec A',
                role: 'sec_admin',
                user_type: 'member',
                status: 'active',
              },
              {
                id: memberA,
                tenant_id: tenantA,
                email: 'mem-a@example.com',
                display_name: 'Member A',
                role: 'member',
                user_type: 'member',
                status: 'active',
              },
              {
                id: 'u-guest-sec-a',
                tenant_id: tenantA,
                email: 'guest-sec@example.com',
                display_name: 'Guest Sec',
                role: 'sec_admin',
                user_type: 'guest',
                status: 'active',
              },
            ])
            .execute();
        });

        await withTenantTransaction(appDbHandle.db, tenantB, async (tx) => {
          await tx
            .insertInto('tenants')
            .values({ id: tenantB, name: 'View B', slug: tenantB })
            .execute();
          await tx
            .insertInto('users')
            .values({
              id: secAdminB,
              tenant_id: tenantB,
              email: 'sec-b@example.com',
              display_name: 'Sec B',
              role: 'sec_admin',
              user_type: 'member',
              status: 'active',
            })
            .execute();
        });

        const publisher = createRetracedPublisher({
          baseUrl: stub.baseUrl,
          projectId: 'proj-view',
          token: 'tok-view',
        });

        const app = createOltpApp({
          db: appDbHandle.db,
          allowTestHeaderAuth: true,
          retracedPublisher: publisher,
        });

        const createRes = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({
            parentId: null,
            name: 'Confidential Deleted Folder',
            classification: 'confidential',
          }),
        });
        expect(createRes.status).toBe(201);
        const { folderId } = (await createRes.json()) as { folderId: string };

        // Soft-delete target folder after creation.
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .updateTable('folders')
            .set({ deleted_at: new Date(), classification: 'public' })
            .where('tenant_id', '=', tenantA)
            .where('id', '=', folderId)
            .execute();
        });

        // Non-admin member AND guest-with-admin-role cannot view audit logs or viewer tokens.
        for (const deniedUserId of [memberA, 'u-guest-sec-a']) {
          const deniedEventsRes = await app.request('/v1/oltp/audit/events', {
            headers: headersFor(tenantA, deniedUserId),
          });
          expect(deniedEventsRes.status).toBe(403);
          const deniedTokenRes = await app.request('/v1/oltp/audit/viewer-token', {
            method: 'POST',
            headers: headersFor(tenantA, deniedUserId),
            body: JSON.stringify({ targetType: 'folder', targetId: folderId }),
          });
          expect(deniedTokenRes.status).toBe(403);
          const deniedBacklogRes = await app.request('/v1/oltp/audit/backlog', {
            headers: headersFor(tenantA, deniedUserId),
          });
          expect(deniedBacklogRes.status).toBe(403);
        }
        expect(stub.viewerTokenRequests).toHaveLength(0);

        // Cross-tenant sec_admin B sees 0 events from Tenant A (FORCE RLS).
        const tenantBEventsRes = await app.request('/v1/oltp/audit/events', {
          headers: headersFor(tenantB, secAdminB),
        });
        expect(tenantBEventsRes.status).toBe(200);
        const tenantBPage = (await tenantBEventsRes.json()) as { events: unknown[] };
        expect(tenantBPage.events).toHaveLength(0);

        // Tenant A sec_admin still sees original immutable confidential snapshot even after folder soft-delete/mutation.
        const adminEventsRes = await app.request(
          `/v1/oltp/audit/events?targetType=folder&targetId=${encodeURIComponent(folderId)}`,
          { headers: headersFor(tenantA, secAdminA) }
        );
        expect(adminEventsRes.status).toBe(200);
        const page = (await adminEventsRes.json()) as {
          events: Array<{ scopeSnapshot: { classification?: string; targetId: string }; metadata: Record<string, unknown> }>;
        };
        expect(page.events).toHaveLength(1);
        expect(page.events[0]!.scopeSnapshot.classification).toBe('confidential');
        expect(page.events[0]!.scopeSnapshot.targetId).toBe(folderId);
        expect(JSON.stringify(page.events[0])).not.toContain('sec-a@example.com');

        // Sec_admin issues short-lived scoped Retraced viewer token (audited without persisting token).
        const tokenRes = await app.request('/v1/oltp/audit/viewer-token', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ targetType: 'folder', targetId: folderId, ttlSeconds: 60 }),
        });
        expect(tokenRes.status).toBe(201);
        const tokenBody = (await tokenRes.json()) as {
          token: string;
          ttlSeconds: number;
          scope: { retracedTargetId: string };
        };
        expect(tokenBody.ttlSeconds).toBe(60);
        expect((tokenBody as { expiryEnforced?: boolean }).expiryEnforced).toBe(true);
        expect(tokenBody.scope.retracedTargetId).toBe(
          retracedTargetIdOf({ tenantId: tenantA, targetType: 'folder', targetId: folderId })
        );
        expect(stub.viewerTokenRequests).toHaveLength(1);

        // If issuer omits expiry, ttlSeconds request must fail closed (422) rather than fabricating expiry.
        stub.enforceViewerTtl = false;
        const unenforcedTtlRes = await app.request('/v1/oltp/audit/viewer-token', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ targetType: 'folder', targetId: folderId, ttlSeconds: 60 }),
        });
        expect(unenforcedTtlRes.status).toBe(422);

        // When ttlSeconds is omitted, unverified issuer expiry returns null/false honestly.
        const unverifiedTokenRes = await app.request('/v1/oltp/audit/viewer-token', {
          method: 'POST',
          headers: headersFor(tenantA, secAdminA),
          body: JSON.stringify({ targetType: 'folder', targetId: folderId }),
        });
        expect(unverifiedTokenRes.status).toBe(201);
        expect(await unverifiedTokenRes.json()).toMatchObject({
          expiresAt: null,
          ttlSeconds: null,
          expiryEnforced: false,
        });
        stub.enforceViewerTtl = true;

        // Microsecond-precision keyset cursor preserves all events sharing a millisecond.
        const microIds = ['al-us-1', 'al-us-2', 'al-us-3'];
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          for (let i = 0; i < microIds.length; i += 1) {
            const ts = `2026-12-17T00:00:01.12345${i}Z`;
            await sql`
              INSERT INTO audit_logs (
                id, tenant_id, actor_id, action, target_type, target_id, status, metadata_json, scope_snapshot_json, created_at
              ) VALUES (
                ${microIds[i]!}, ${tenantA}, ${secAdminA}, 'micro.cursor.test', 'tenant', ${tenantA}, 'allowed', '{}'::jsonb,
                ${JSON.stringify({ tenantId: tenantA, targetType: 'tenant', targetId: tenantA, capturedAt: ts })}::jsonb,
                ${ts}::timestamptz
              )
            `.execute(tx);
          }
        });

        const pagedIds: string[] = [];
        let nextCursor: string | null = null;
        do {
          const qs = new URLSearchParams({
            action: 'micro.cursor.test',
            limit: '1',
            ...(nextCursor ? { cursor: nextCursor } : {}),
          });
          const pRes = await app.request(`/v1/oltp/audit/events?${qs.toString()}`, {
            headers: headersFor(tenantA, secAdminA),
          });
          expect(pRes.status).toBe(200);
          const pBody = (await pRes.json()) as {
            events: Array<{ id: string }>;
            nextCursor: string | null;
          };
          for (const ev of pBody.events) pagedIds.push(ev.id);
          nextCursor = pBody.nextCursor;
        } while (nextCursor);
        expect(pagedIds).toEqual(['al-us-3', 'al-us-2', 'al-us-1']);

        // Issued token values must never be stored in audit_logs or outbox_events.
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          const rows = await tx
            .selectFrom('audit_logs')
            .select('metadata_json')
            .where('tenant_id', '=', tenantA)
            .where('action', '=', 'audit.viewer_token.issue')
            .execute();
          expect(rows).toHaveLength(2);
          expect(JSON.stringify(rows)).not.toContain(tokenBody.token);
        });

        // Backlog endpoint returns counts for sec_admin.
        const backlogRes = await app.request('/v1/oltp/audit/backlog', {
          headers: headersFor(tenantA, secAdminA),
        });
        expect(backlogRes.status).toBe(200);
        expect(((await backlogRes.json()) as { pendingCount: number }).pendingCount).toBe(3);

        // Stale epoch is rejected with 409 STALE_CONTEXT.
        const staleRes = await app.request('/v1/oltp/audit/events', {
          headers: headersFor(tenantA, secAdminA, { 'x-accesskit-expected-epoch': '1:999' }),
        });
        expect(staleRes.status).toBe(409);

        // Demoting sec_adminA to member immediately revokes access.
        await withTenantTransaction(appDbHandle.db, tenantA, async (tx) => {
          await tx
            .updateTable('users')
            .set({ role: 'member', permission_epoch: '2' })
            .where('tenant_id', '=', tenantA)
            .where('id', '=', secAdminA)
            .execute();
        });
        const revokedRes = await app.request('/v1/oltp/audit/events', {
          headers: headersFor(tenantA, secAdminA),
        });
        expect(revokedRes.status).toBe(403);
      } finally {
        await stub.close();
      }
    });

    it('AC-28 / AC-29: exports scrubbed OTLP traces & low-cardinality metrics, never samples mandatory audit DB writes, and degrades cleanly on OTLP collector outage/hang', async () => {
      const tenantId = `tenant-otel-${crypto.randomBytes(4).toString('hex')}`;
      const adminId = 'u-otel-admin';
      const collector = await startOtlpCollectorStub();

      try {
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .insertInto('tenants')
            .values({ id: tenantId, name: 'OTel Tenant', slug: tenantId })
            .execute();
          await tx
            .insertInto('users')
            .values({
              id: adminId,
              tenant_id: tenantId,
              email: 'otel-admin-secret@example.com',
              display_name: 'OTel Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            })
            .execute();
        });

        const logLines: string[] = [];
        const telemetry = createOltpTelemetry({
          otlpEndpoint: collector.endpoint,
          traceSampleRatio: 1,
          exportTimeoutMs: 250,
          metricExportIntervalMs: 5_000,
          logSink: (line) => logLines.push(line),
        });

        const app = createOltpApp({
          db: appDbHandle.db,
          allowTestHeaderAuth: true,
          telemetry,
        });

        // 1) Normal HTTP requests export scrubbed OTLP trace + low-cardinality metric payloads.
        const createRes = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId, {
            'X-Request-Id': 'corr-otel-live-1',
            Authorization: 'Bearer super-secret-jwt-token-xyz',
          }),
          body: JSON.stringify({ parentId: null, name: 'OTel Folder' }),
        });
        expect(createRes.status).toBe(201);
        expect(createRes.headers.get('x-request-id')).toBe('corr-otel-live-1');
        expect(createRes.headers.get('x-trace-id')).toMatch(/^[0-9a-f]{32}$/);

        await telemetry.forceFlush(1_500);
        // Allow local HTTP loop turn to finish collecting both traces and metrics.
        for (let i = 0; i < 10 && (collector.tracePayloads.length === 0 || collector.metricPayloads.length === 0); i += 1) {
          await sleep(25);
        }

        expect(collector.tracePayloads.length).toBeGreaterThan(0);
        expect(collector.metricPayloads.length).toBeGreaterThan(0);

        const traceBlob = collector.tracePayloads.join('\n');
        expect(traceBlob).toContain('corr-otel-live-1');
        expect(traceBlob).toContain('/v1/oltp/folders');
        expect(traceBlob).not.toContain('super-secret-jwt-token-xyz');
        expect(traceBlob).not.toContain('otel-admin-secret@example.com');

        const metricBlob = collector.metricPayloads.join('\n');
        expect(metricBlob).toContain('oltp.http.requests');
        expect(metricBlob).toContain('/v1/oltp/folders');
        expect(metricBlob).not.toContain(tenantId);
        expect(metricBlob).not.toContain(adminId);
        expect(metricBlob).not.toContain('corr-otel-live-1');

        // Structured log preserves correlationId + traceId without leaking secret auth header.
        const joinedLogs = logLines.join('\n');
        expect(joinedLogs).toContain('corr-otel-live-1');
        expect(joinedLogs).not.toContain('super-secret-jwt-token-xyz');

        // 2) Collector outage/hang NEVER breaks or stalls OLTP business reads/writes.
        collector.mode = 'hang';
        const duringHangStart = Date.now();
        const duringHangRes = await app.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Folder During Collector Hang' }),
        });
        expect(duringHangRes.status).toBe(201);
        expect(Date.now() - duringHangStart).toBeLessThan(1_000);

        // Shutdown returns promptly despite hanging collector.
        const shutdownStart = Date.now();
        await telemetry.shutdown(300);
        expect(Date.now() - shutdownStart).toBeLessThan(1_000);

        // 3) traceSampleRatio=0 drops traces, yet mandatory audit_logs & outbox_events still commit 100%.
        collector.mode = 'ok';
        collector.tracePayloads.length = 0;
        const unsampledTelemetry = createOltpTelemetry({
          otlpEndpoint: collector.endpoint,
          traceSampleRatio: 0,
          exportTimeoutMs: 250,
          metricExportIntervalMs: 5_000,
        });
        const unsampledApp = createOltpApp({
          db: appDbHandle.db,
          allowTestHeaderAuth: true,
          telemetry: unsampledTelemetry,
        });

        const unsampledRes = await unsampledApp.request('/v1/oltp/folders', {
          method: 'POST',
          headers: headersFor(tenantId, adminId),
          body: JSON.stringify({ parentId: null, name: 'Audit Never Sampled Folder' }),
        });
        expect(unsampledRes.status).toBe(201);
        const { operationId } = (await unsampledRes.json()) as { operationId: string };
        await unsampledTelemetry.forceFlush(500);
        expect(collector.tracePayloads).toHaveLength(0);

        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          const auditRow = await tx
            .selectFrom('audit_logs')
            .select('id')
            .where('tenant_id', '=', tenantId)
            .where('operation_id', '=', operationId)
            .executeTakeFirst();
          expect(auditRow).toBeDefined();

          const outboxRow = await tx
            .selectFrom('outbox_events')
            .select('id')
            .where('tenant_id', '=', tenantId)
            .where('operation_id', '=', operationId)
            .executeTakeFirst();
          expect(outboxRow).toBeDefined();
        });

        await unsampledTelemetry.shutdown(300);

        // 4) Restart seeding: even with 0 pending jobs / 0 dispatches, pre-existing DLQ rows
        // are seeded on worker.start() so monitoring never loses dead-letter visibility.
        const dlqEventId = crypto.randomUUID();
        await withTenantTransaction(appDbHandle.db, tenantId, async (tx) => {
          await tx
            .insertInto('outbox_events')
            .values({
              id: dlqEventId,
              tenant_id: tenantId,
              operation_id: crypto.randomUUID(),
              event_type: 'folder.created',
              sink: 'retraced',
              payload_json: { folderId: 'fld-dlq', actorId: adminId },
              scope_snapshot_json: {
                tenantId,
                targetType: 'folder',
                targetId: 'fld-dlq',
                capturedAt: new Date().toISOString(),
              },
              status: 'dead_letter',
              attempts: 5,
              max_attempts: 5,
              last_error: 'simulated dlq error',
            })
            .execute();
        });

        const dlqMetricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
        const dlqTelemetry = createOltpTelemetry({
          metricReaders: [
            new PeriodicExportingMetricReader({
              exporter: dlqMetricExporter,
              exportIntervalMillis: 60_000,
            }),
          ],
        });
        const dlqBoss = new PgBoss({
          connectionString: appUrl,
          migrate: false,
          createSchema: false,
          supervise: false,
        });
        await dlqBoss.start();
        const dlqWorker = new OutboxWorker({
          db: appDbHandle.db,
          boss: dlqBoss,
          telemetry: dlqTelemetry,
          backlogRefreshIntervalMs: 60_000,
          sinks: { retraced: async () => ({ status: 'delivered' }) },
        });
        try {
          await dlqWorker.start();
          await dlqTelemetry.forceFlush(1_000);

          const metrics = dlqMetricExporter
            .getMetrics()
            .flatMap((rm) => rm.scopeMetrics)
            .flatMap((sm) => sm.metrics);
          const dlqMetric = metrics.find((m) => m.descriptor.name === 'oltp.outbox.dead_letter');
          expect(Number(dlqMetric?.dataPoints[0]?.value ?? 0)).toBeGreaterThanOrEqual(1);

          // Verify summary function owner is a non-login BYPASSRLS owner isolated from runtime superuser.
          const ownerInfo = await adminPool.query<{
            rolname: string;
            rolsuper: boolean;
            rolcanlogin: boolean;
            rolbypassrls: boolean;
          }>(`
            SELECT r.rolname, r.rolsuper, r.rolcanlogin, r.rolbypassrls
              FROM pg_proc p
              JOIN pg_namespace n ON n.oid = p.pronamespace
              JOIN pg_roles r ON r.oid = p.proowner
             WHERE n.nspname = 'public'
               AND p.proname = 'get_outbox_sink_backlog_summary'
          `);
          expect(ownerInfo.rows[0]).toEqual({
            rolname: 'files_outbox_backlog_owner',
            rolsuper: false,
            rolcanlogin: false,
            rolbypassrls: true,
          });
        } finally {
          await dlqWorker.stop();
          await dlqBoss.stop({ graceful: false });
          await dlqTelemetry.shutdown(300);
        }
      } finally {
        await collector.close();
      }
    });
  }
);
