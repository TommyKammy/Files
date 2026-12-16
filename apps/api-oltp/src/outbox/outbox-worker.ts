import type { Kysely } from 'kysely';
import type { Job, PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase, OutboxEventRow } from '../db/types.js';
import {
  claimOutboxEvent,
  completeOutboxEvent,
  failOutboxEvent,
  OLTP_OUTBOX_QUEUE,
} from './outbox-service.js';

export interface OutboxDispatchPayload {
  tenantId: string;
  outboxEventId?: string;
}

export type OutboxSinkHandler = (event: OutboxEventRow) => Promise<void>;

export interface OutboxWorkerOptions {
  db: Kysely<OltpDatabase>;
  boss: PgBoss;
  sinks: Record<string, OutboxSinkHandler>;
  leaseMs?: number;
  retryBackoffMs?: number;
  pollingIntervalSeconds?: number;
}

export class OutboxWorker {
  private readonly db: Kysely<OltpDatabase>;
  private readonly boss: PgBoss;
  private readonly sinks: Record<string, OutboxSinkHandler>;
  private readonly leaseMs: number;
  private readonly retryBackoffMs: number;
  private readonly pollingIntervalSeconds: number;
  private workerId: string | null = null;

  constructor(options: OutboxWorkerOptions) {
    this.db = options.db;
    this.boss = options.boss;
    this.sinks = options.sinks;
    this.leaseMs = options.leaseMs ?? 30_000;
    this.retryBackoffMs = options.retryBackoffMs ?? 1_000;
    this.pollingIntervalSeconds = options.pollingIntervalSeconds ?? 0.5;
  }

  async start(): Promise<string> {
    this.workerId = await this.boss.work<OutboxDispatchPayload>(
      OLTP_OUTBOX_QUEUE,
      {
        batchSize: 1,
        pollingIntervalSeconds: this.pollingIntervalSeconds,
      },
      async (jobs: Job<OutboxDispatchPayload>[]) => {
        for (const job of jobs) {
          await this.processSingleDispatch(job.data);
        }
      }
    );
    return this.workerId;
  }

  async stop(): Promise<void> {
    if (this.workerId) {
      await this.boss.offWork(OLTP_OUTBOX_QUEUE, { id: this.workerId, wait: true });
      this.workerId = null;
    }
  }

  async processSingleDispatch(data: OutboxDispatchPayload): Promise<'delivered' | 'retried' | 'dead_letter' | 'empty'> {
    const claimed = await withTenantTransaction(this.db, data.tenantId, (tx) =>
      claimOutboxEvent(tx, {
        tenantId: data.tenantId,
        eventId: data.outboxEventId,
        leaseMs: this.leaseMs,
      })
    );

    if (!claimed) {
      if (data.outboxEventId) {
        const pendingState = await withTenantTransaction(this.db, data.tenantId, (tx) =>
          tx
            .selectFrom('outbox_events')
            .select('status')
            .where('tenant_id', '=', data.tenantId)
            .where('id', '=', data.outboxEventId!)
            .executeTakeFirst()
        );
        if (pendingState && (pendingState.status === 'pending' || pendingState.status === 'processing')) {
          throw new Error(
            `Outbox event ${data.outboxEventId} is currently ${pendingState.status} and not yet claimable`
          );
        }
      }
      return 'empty';
    }

    const { event, leaseToken } = claimed;
    const handler = this.sinks[event.sink];
    if (!handler) {
      const errMessage = `No registered sink handler for sink=${event.sink}`;
      const failOutcome = await withTenantTransaction(this.db, data.tenantId, (tx) =>
        failOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          errorMessage: errMessage,
          retryBackoffMs: this.retryBackoffMs,
        })
      );
      if (failOutcome.deadLettered) {
        return 'dead_letter';
      }
      throw new Error(errMessage);
    }

    try {
      await handler(event);
      await withTenantTransaction(this.db, data.tenantId, (tx) =>
        completeOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
        })
      );
      return 'delivered';
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const failOutcome = await withTenantTransaction(this.db, data.tenantId, (tx) =>
        failOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          errorMessage: message,
          retryBackoffMs: this.retryBackoffMs,
        })
      );
      if (failOutcome.deadLettered) {
        return 'dead_letter';
      }
      // Throw so pg-boss reschedules according to queue retry settings.
      throw err;
    }
  }
}
