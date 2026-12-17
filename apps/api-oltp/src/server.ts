import { serve } from '@hono/node-server';
import { PgBoss } from 'pg-boss';
import { createOltpApp } from './app.js';
import { createOltpDb } from './db/connection.js';
import { OLTP_OUTBOX_QUEUE } from './outbox/outbox-service.js';
import { OutboxWorker } from './outbox/outbox-worker.js';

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

async function main(): Promise<void> {
  const databaseUrl = process.env.OLTP_DATABASE_URL?.trim();
  if (!databaseUrl) {
    throw new Error('OLTP_DATABASE_URL is required');
  }

  const { hostname, port } = parseBindAddr();
  const dbHandle = createOltpDb(databaseUrl);

  const startWorker = process.env.OLTP_OUTBOX_WORKER_ENABLED !== 'false';
  const supervise = process.env.OLTP_PG_BOSS_SUPERVISE !== 'false';
  const boss = new PgBoss({
    connectionString: databaseUrl,
    migrate: false,
    createSchema: false,
    supervise,
  });

  boss.on('error', (err) => {
    console.error('[api-oltp] pg-boss error:', err.message);
  });

  await boss.start();

  let worker: OutboxWorker | null = null;
  if (startWorker) {
    const existingQueue = await boss.getQueue(OLTP_OUTBOX_QUEUE);
    if (!existingQueue) {
      throw new Error(
        `Required pg-boss queue "${OLTP_OUTBOX_QUEUE}" is not provisioned; run OLTP migrations before starting server`
      );
    }
    worker = new OutboxWorker({
      db: dbHandle.db,
      boss,
      sinks: {
        retraced: async (event) => {
          // Phase 2 Issue 2.4 connects Retraced delivery here.
          console.info(
            JSON.stringify({
              component: 'outbox-worker',
              sink: event.sink,
              eventType: event.event_type,
              operationId: event.operation_id,
            })
          );
        },
      },
    });
    await worker.start();
  }

  const app = createOltpApp({ db: dbHandle.db, boss });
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
    if (worker) {
      await worker.stop();
    }
    await boss.stop({ graceful: true, timeout: 5_000 });
    await dbHandle.close();
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

void main().catch((err) => {
  console.error('[api-oltp] fatal startup error:', err);
  process.exit(1);
});
