import { serve } from '@hono/node-server';
import { pathToFileURL } from 'node:url';
import { sql, type Kysely } from 'kysely';
import { PgBoss } from 'pg-boss';
import { createOltpApp } from './app.js';
import { createOltpDb } from './db/connection.js';
import type { OltpDatabase } from './db/types.js';
import {
  DEFAULT_OUTBOX_CAPACITY_POLICY,
  type OutboxCapacityPolicy,
} from './observability/audit-types.js';
import { createOltpTelemetry } from './observability/otel.js';
import {
  createRetracedPublisher,
  type RetracedPublisher,
} from './observability/retraced-publisher.js';
import { OLTP_CAS_GC_QUEUE } from './domain/cas.js';
import { OLTP_AI_CLASSIFY_QUEUE } from './domain/folder-ai-policy.js';
import { OLTP_RETENTION_PURGE_QUEUE } from './domain/version-retention.js';
import { OLTP_OUTBOX_QUEUE } from './outbox/outbox-service.js';
import { AiClassificationWorker } from './outbox/ai-classification-worker.js';
import { CasGcWorker } from './outbox/cas-gc-worker.js';
import { RetentionPurgeWorker } from './outbox/retention-purge-worker.js';
import { OutboxWorker, type OutboxSinkHandler } from './outbox/outbox-worker.js';
import { assertValidDataPlaneSecret } from './domain/data-plane-ticket.js';
import { createAiModelRuntimeFromEnv } from './domain/ai-egress-guard.js';
import { createOidcConfigFromEnv } from './domain/oidc.js';
import { hasConfiguredCursorSigningSecret } from './repositories/authorization-repository.js';
import { createSyncContentInspectorFromEnv } from './repositories/sync-content-inspector.js';
import { createOltpObjectStoresFromEnv } from './repositories/s3-object-store.js';
import {
  StartupConfigurationError,
  resolveEffectiveStartupEnvironment,
  validateStartupEnvironment,
} from './security/startup-guards.js';

function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`Invalid positive integer env ${name}: ${raw}`);
  }
  return parsed;
}

function parseCapacityPolicyFromEnv(): Partial<OutboxCapacityPolicy> {
  return {
    maxPendingCount: parsePositiveIntEnv(
      'OLTP_AUDIT_MAX_PENDING',
      DEFAULT_OUTBOX_CAPACITY_POLICY.maxPendingCount
    ),
    maxOldestPendingAgeMs: parsePositiveIntEnv(
      'OLTP_AUDIT_MAX_AGE_MS',
      DEFAULT_OUTBOX_CAPACITY_POLICY.maxOldestPendingAgeMs
    ),
    maxDeadLetterCount: parsePositiveIntEnv(
      'OLTP_AUDIT_MAX_DEAD_LETTER',
      DEFAULT_OUTBOX_CAPACITY_POLICY.maxDeadLetterCount
    ),
    enforceWriteHalt: process.env.OLTP_AUDIT_ENFORCE_WRITE_HALT !== 'false',
  };
}

function createRetracedPublisherFromEnv(): RetracedPublisher | undefined {
  const baseUrl = process.env.RETRACED_BASE_URL?.trim();
  const projectId = process.env.RETRACED_PROJECT_ID?.trim();
  const token = process.env.RETRACED_PUBLISHER_TOKEN?.trim();
  if (!baseUrl && !projectId && !token) {
    return undefined;
  }
  if (!baseUrl || !projectId || !token) {
    throw new Error(
      'Partial Retraced configuration: RETRACED_BASE_URL, RETRACED_PROJECT_ID, and RETRACED_PUBLISHER_TOKEN must all be set together'
    );
  }
  return createRetracedPublisher({
    baseUrl,
    projectId,
    token,
    timeoutMs: parsePositiveIntEnv('RETRACED_TIMEOUT_MS', 5_000),
    maxConcurrent: parsePositiveIntEnv('RETRACED_MAX_CONCURRENT', 4),
    component: 'files-api-oltp',
    version: process.env.OTEL_SERVICE_VERSION?.trim() || '0.1.0',
  });
}

function createDataPlaneConfigFromEnv():
  | { gatewayBaseUrl: string; ticketSecret: string; internalToken: string; ticketTtlSeconds?: number }
  | undefined {
  const gatewayBaseUrl = process.env.DATA_PLANE_GATEWAY_URL?.trim();
  const ticketSecret = process.env.DATA_PLANE_TICKET_SECRET;
  const internalToken = process.env.DATA_PLANE_INTERNAL_TOKEN;
  if (!gatewayBaseUrl && !ticketSecret && !internalToken) {
    return undefined;
  }
  if (!gatewayBaseUrl || !ticketSecret || !internalToken) {
    throw new Error(
      'Partial data plane configuration: DATA_PLANE_GATEWAY_URL, DATA_PLANE_TICKET_SECRET, and DATA_PLANE_INTERNAL_TOKEN must all be set together'
    );
  }
  assertValidDataPlaneSecret(ticketSecret, 'DATA_PLANE_TICKET_SECRET');
  assertValidDataPlaneSecret(internalToken, 'DATA_PLANE_INTERNAL_TOKEN');
  if (!/^[\x21-\x7e]+$/.test(internalToken)) {
    throw new Error(
      'DATA_PLANE_INTERNAL_TOKEN must contain only printable ASCII characters without whitespace'
    );
  }
  return {
    gatewayBaseUrl,
    ticketSecret,
    internalToken,
    ticketTtlSeconds: parsePositiveIntEnv('DATA_PLANE_TICKET_TTL_SECONDS', 60),
  };
}

function parseBindAddr(): { hostname: string; port: number } {
  const hostname = process.env.OLTP_HOST?.trim() || '127.0.0.1';
  const rawPort = process.env.OLTP_PORT?.trim() || '8791';
  const port = Number.parseInt(rawPort, 10);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid OLTP_PORT: ${rawPort}`);
  }
  const allowNonLoopback = process.env.OLTP_ALLOW_NON_LOOPBACK === 'true';
  if (!allowNonLoopback && hostname !== '127.0.0.1' && hostname !== '::1' && hostname !== 'localhost') {
    throw new Error(
      `Refusing non-loopback OLTP_HOST="${hostname}" without OLTP_ALLOW_NON_LOOPBACK=true`
    );
  }
  return { hostname, port };
}

/**
 * Fails closed at startup if the PostgreSQL runtime role (`current_user` or
 * `session_user`) holds SUPERUSER, BYPASSRLS, CREATEROLE, owns any application
 * table, or is a direct or transitive member (`pg_has_role(..., 'MEMBER')`) of
 * any such role (`DAT-02` / `AC-21` / `C-09d`).
 * `allowPrivileged: true` is refused in production (including unset `NODE_ENV`).
 */
export async function assertNonPrivilegedDbRole(
  db: Kysely<OltpDatabase>,
  options?: { allowPrivileged?: boolean; env?: NodeJS.ProcessEnv }
): Promise<{
  runtimeRole: string;
  sessionRole: string;
  isSuperuser: boolean;
  bypassRls: boolean;
  isCreateRole: boolean;
  isMemberOfSuperuser: boolean;
  isMemberOfBypassRls: boolean;
  isMemberOfCreateRole: boolean;
  ownsOrMemberOfTableOwner: boolean;
}> {
  const effectiveEnv = resolveEffectiveStartupEnvironment(options?.env ?? process.env);
  if (options?.allowPrivileged && effectiveEnv === 'production') {
    throw new StartupConfigurationError(
      'Refusing startup: OLTP_ALLOW_PRIVILEGED_DB_ROLE is disallowed in production',
      ['OLTP_ALLOW_PRIVILEGED_DB_ROLE']
    );
  }

  const roleRes = await sql<{
    current_user: string;
    session_user: string;
    direct_super: boolean;
    direct_bypassrls: boolean;
    direct_createrole: boolean;
    member_of_super: boolean;
    member_of_bypassrls: boolean;
    member_of_createrole: boolean;
    owns_or_member_of_table_owner: boolean;
  }>`
    SELECT current_user::text AS current_user,
           session_user::text AS session_user,
           r.rolsuper AS direct_super,
           r.rolbypassrls AS direct_bypassrls,
           r.rolcreaterole AS direct_createrole,
           EXISTS (
             SELECT 1
               FROM pg_roles pr
              WHERE pr.rolsuper
                AND (
                  pg_has_role(current_user, pr.oid, 'MEMBER')
                  OR pg_has_role(session_user, pr.oid, 'MEMBER')
                )
           ) AS member_of_super,
           EXISTS (
             SELECT 1
               FROM pg_roles pr
              WHERE pr.rolbypassrls
                AND (
                  pg_has_role(current_user, pr.oid, 'MEMBER')
                  OR pg_has_role(session_user, pr.oid, 'MEMBER')
                )
           ) AS member_of_bypassrls,
           EXISTS (
             SELECT 1
               FROM pg_roles pr
              WHERE pr.rolcreaterole
                AND (
                  pg_has_role(current_user, pr.oid, 'MEMBER')
                  OR pg_has_role(session_user, pr.oid, 'MEMBER')
                )
           ) AS member_of_createrole,
           EXISTS (
             SELECT 1
               FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relkind IN ('r', 'p')
                AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                AND n.nspname NOT LIKE 'pg_toast%'
                AND n.nspname NOT LIKE 'pg_temp%'
                AND (
                  pg_has_role(current_user, c.relowner, 'MEMBER')
                  OR pg_has_role(session_user, c.relowner, 'MEMBER')
                )
           ) AS owns_or_member_of_table_owner
      FROM pg_roles r
     WHERE r.rolname = current_user
  `.execute(db);

  const row = roleRes.rows[0];
  if (
    !row ||
    typeof row.direct_super !== 'boolean' ||
    typeof row.direct_bypassrls !== 'boolean' ||
    typeof row.direct_createrole !== 'boolean' ||
    typeof row.member_of_super !== 'boolean' ||
    typeof row.member_of_bypassrls !== 'boolean' ||
    typeof row.member_of_createrole !== 'boolean' ||
    typeof row.owns_or_member_of_table_owner !== 'boolean'
  ) {
    throw new Error('Failed to verify current PostgreSQL role in pg_roles');
  }

  const runtimeRole = row.current_user;
  const sessionRole = row.session_user;
  const isSuperuser = row.direct_super;
  const bypassRls = row.direct_bypassrls;
  const isCreateRole = row.direct_createrole;
  const isMemberOfSuperuser = row.member_of_super;
  const isMemberOfBypassRls = row.member_of_bypassrls;
  const isMemberOfCreateRole = row.member_of_createrole;
  const ownsOrMemberOfTableOwner = row.owns_or_member_of_table_owner;

  const hasDisallowedPrivilege =
    isSuperuser ||
    bypassRls ||
    isCreateRole ||
    isMemberOfSuperuser ||
    isMemberOfBypassRls ||
    isMemberOfCreateRole ||
    ownsOrMemberOfTableOwner;

  if (hasDisallowedPrivilege && !options?.allowPrivileged) {
    const reasons: string[] = [];
    if (isSuperuser) reasons.push('rolsuper=true');
    if (bypassRls) reasons.push('rolbypassrls=true');
    if (isCreateRole) reasons.push('rolcreaterole=true');
    if (isMemberOfSuperuser) reasons.push('member_of_super=true');
    if (isMemberOfBypassRls) reasons.push('member_of_bypassrls=true');
    if (isMemberOfCreateRole) reasons.push('member_of_createrole=true');
    if (ownsOrMemberOfTableOwner) reasons.push('owns_or_member_of_table_owner=true');
    throw new Error(
      `Refusing startup with privileged PostgreSQL role "${runtimeRole}" (session_user="${sessionRole}", ${reasons.join(', ')}); configure OLTP_DATABASE_URL with a least-privilege role`
    );
  }

  return {
    runtimeRole,
    sessionRole,
    isSuperuser,
    bypassRls,
    isCreateRole,
    isMemberOfSuperuser,
    isMemberOfBypassRls,
    isMemberOfCreateRole,
    ownsOrMemberOfTableOwner,
  };
}

export async function startServer(): Promise<void> {
  const databaseUrl = process.env.OLTP_DATABASE_URL?.trim();
  if (!databaseUrl) {
    throw new Error('OLTP_DATABASE_URL is required');
  }

  const { hostname, port } = parseBindAddr();
  const { effectiveEnv } = validateStartupEnvironment(process.env);
  if (effectiveEnv !== 'production' && !hasConfiguredCursorSigningSecret(32)) {
    console.warn(
      JSON.stringify({
        level: 'warn',
        event: 'oltp.cursor_secret_ephemeral',
        message: 'OLTP_CURSOR_SIGNING_SECRET is unset or <32 chars; cursors will not survive restarts or multi-process hops.',
      })
    );
  }
  const dbHandle = createOltpDb(databaseUrl);

  const sampleRatioRaw = process.env.OTEL_TRACES_SAMPLE_RATIO?.trim();
  const traceSampleRatio = sampleRatioRaw ? Number.parseFloat(sampleRatioRaw) : 1;
  const telemetry = createOltpTelemetry({
    serviceName: process.env.OTEL_SERVICE_NAME?.trim() || 'files-api-oltp',
    serviceVersion: process.env.OTEL_SERVICE_VERSION?.trim() || '0.1.0',
    otlpEndpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT?.trim() || undefined,
    traceSampleRatio: Number.isFinite(traceSampleRatio) ? traceSampleRatio : 1,
    exportTimeoutMs: parsePositiveIntEnv('OTEL_EXPORTER_OTLP_TIMEOUT_MS', 2_000),
  });

  try {
    await assertNonPrivilegedDbRole(dbHandle.db, {
      allowPrivileged: process.env.OLTP_ALLOW_PRIVILEGED_DB_ROLE === 'true',
      env: process.env,
    });
  } catch (err) {
    await telemetry.shutdown(3_000).catch(() => undefined);
    await dbHandle.close().catch(() => undefined);
    throw err;
  }

  const retracedPublisher = createRetracedPublisherFromEnv();
  const auditCapacityPolicy = parseCapacityPolicyFromEnv();
  const allowNoopSink = process.env.RETRACED_ALLOW_NOOP_SINK === 'true';

  const retracedSink: OutboxSinkHandler = retracedPublisher
    ? retracedPublisher.asOutboxSink()
    : allowNoopSink
      ? async (event) => {
          telemetry.log('info', 'outbox.retraced.noop', {
            operationId: event.operation_id,
            fields: {
              'outbox.sink': event.sink,
              'outbox.event_type': event.event_type,
            },
          });
          return { status: 'delivered' };
        }
      : async () => ({ status: 'retry', reason: 'sink_unconfigured' });

  const startOutboxWorker = process.env.OLTP_OUTBOX_WORKER_ENABLED !== 'false';
  const startCasGcWorker = process.env.OLTP_CAS_GC_WORKER_ENABLED !== 'false';
  const startAiClassifyWorker = process.env.OLTP_AI_CLASSIFY_WORKER_ENABLED !== 'false';
  const startRetentionPurgeWorker = process.env.OLTP_RETENTION_PURGE_WORKER_ENABLED !== 'false';
  const supervise = process.env.OLTP_PG_BOSS_SUPERVISE !== 'false';

  const dataPlane = createDataPlaneConfigFromEnv();
  const objectStores = createOltpObjectStoresFromEnv();
  const syncContentInspector = createSyncContentInspectorFromEnv();
  const aiRuntime = createAiModelRuntimeFromEnv();
  const oidc = createOidcConfigFromEnv();

  const boss = new PgBoss({
    connectionString: databaseUrl,
    migrate: false,
    createSchema: false,
    supervise,
  });

  boss.on('error', (err) => {
    telemetry.log('error', 'pgboss.error', { fields: { error: err.message } });
  });

  let worker: OutboxWorker | null = null;
  let casGcWorker: CasGcWorker | null = null;
  let aiClassifyWorker: AiClassificationWorker | null = null;
  let retentionPurgeWorker: RetentionPurgeWorker | null = null;
  try {
    await boss.start();

    if (startOutboxWorker) {
      const existingQueue = await boss.getQueue(OLTP_OUTBOX_QUEUE);
      if (!existingQueue) {
        throw new Error(
          `Required pg-boss queue "${OLTP_OUTBOX_QUEUE}" is not provisioned; run OLTP migrations before starting server`
        );
      }
      worker = new OutboxWorker({
        db: dbHandle.db,
        boss,
        telemetry,
        sinks: {
          retraced: retracedSink,
        },
      });
      await worker.start();
    }

    if (startCasGcWorker && objectStores?.syncObjectStore) {
      const existingCasQueue = await boss.getQueue(OLTP_CAS_GC_QUEUE);
      if (!existingCasQueue) {
        throw new Error(
          `Required pg-boss queue "${OLTP_CAS_GC_QUEUE}" is not provisioned; run OLTP migrations before starting server`
        );
      }
      casGcWorker = new CasGcWorker({
        db: dbHandle.db,
        boss,
        store: objectStores.syncObjectStore,
        noteAttachmentStore: objectStores.noteAttachmentStore,
        telemetry,
        auditCapacityPolicy,
      });
      await casGcWorker.start();
    }

    if (startAiClassifyWorker && aiRuntime) {
      const existingAiQueue = await boss.getQueue(OLTP_AI_CLASSIFY_QUEUE);
      if (!existingAiQueue) {
        throw new Error(
          `Required pg-boss queue "${OLTP_AI_CLASSIFY_QUEUE}" is not provisioned; run OLTP migrations before starting server`
        );
      }
      aiClassifyWorker = new AiClassificationWorker({
        db: dbHandle.db,
        boss,
        aiRuntime,
        telemetry,
        auditCapacityPolicy,
      });
      await aiClassifyWorker.start();
    }

    if (startRetentionPurgeWorker) {
      const existingRetentionQueue = await boss.getQueue(OLTP_RETENTION_PURGE_QUEUE);
      if (!existingRetentionQueue) {
        throw new Error(
          `Required pg-boss queue "${OLTP_RETENTION_PURGE_QUEUE}" is not provisioned; run OLTP migrations before starting server`
        );
      }
      retentionPurgeWorker = new RetentionPurgeWorker({
        db: dbHandle.db,
        boss,
        store: objectStores?.syncObjectStore,
        telemetry,
        auditCapacityPolicy,
      });
      await retentionPurgeWorker.start();
    }
  } catch (err) {
    if (retentionPurgeWorker) await retentionPurgeWorker.stop().catch(() => undefined);
    if (aiClassifyWorker) await aiClassifyWorker.stop().catch(() => undefined);
    if (casGcWorker) await casGcWorker.stop().catch(() => undefined);
    if (worker) await worker.stop().catch(() => undefined);
    await boss.stop({ graceful: true, timeout: 5_000 }).catch(() => undefined);
    await telemetry.shutdown(3_000).catch(() => undefined);
    await dbHandle.close().catch(() => undefined);
    throw err;
  }
  const allowInsecureLocalCookies =
    process.env.OIDC_ALLOW_INSECURE_LOCAL_COOKIES === 'true' ||
    process.env.OLTP_ALLOW_INSECURE_LOCAL_COOKIES === 'true';
  const appOriginHost = (() => {
    try {
      return new URL(oidc?.appOrigin ?? process.env.APP_ORIGIN ?? '').hostname.toLowerCase();
    } catch {
      return '';
    }
  })();
  const isLoopbackOrigin =
    appOriginHost === 'localhost' || appOriginHost === '127.0.0.1' || appOriginHost === '::1' || appOriginHost === '[::1]';
  const isLoopbackBind =
    hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
  const allowDevAuth =
    effectiveEnv !== 'production' &&
    process.env.ALLOW_DEV_AUTH === 'true' &&
    allowInsecureLocalCookies &&
    isLoopbackBind &&
    (isLoopbackOrigin || !oidc);
  const devAuthTenantId =
    process.env.DEFAULT_TENANT_ID?.trim() ||
    process.env.OIDC_DEFAULT_TENANT_ID?.trim() ||
    undefined;
  const mcpSyntheticAllowedTenantIds = (process.env.OLTP_MCP_SYNTHETIC_TENANT_IDS ?? '')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  const app = createOltpApp({
    db: dbHandle.db,
    boss,
    telemetry,
    retracedPublisher,
    auditCapacityPolicy,
    dataPlane,
    noteAttachmentStore: objectStores?.noteAttachmentStore,
    syncObjectStore: objectStores?.syncObjectStore,
    syncContentInspector,
    aiRuntime,
    oidc,
    allowDevAuth,
    devAuthTenantId,
    mcpSyntheticAllowedTenantIds,
  });
  const server = serve(
    {
      fetch: app.fetch,
      hostname,
      port,
    },
    (info) => {
      console.info(`[api-oltp] listening on http://${info.address}:${info.port}`);
    }
  );

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.info(`[api-oltp] shutting down on ${signal}`);
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
    if (retentionPurgeWorker) {
      await retentionPurgeWorker.stop();
    }
    if (aiClassifyWorker) {
      await aiClassifyWorker.stop();
    }
    if (casGcWorker) {
      await casGcWorker.stop();
    }
    if (worker) {
      await worker.stop();
    }
    await boss.stop({ graceful: true, timeout: 5_000 });
    await telemetry.shutdown(3_000);
    await dbHandle.close();
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

const entryHref = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (import.meta.url === entryHref) {
  void startServer().catch((err) => {
    console.error('[api-oltp] fatal startup error:', err);
    process.exit(1);
  });
}
