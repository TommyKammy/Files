import type { Kysely, Transaction } from 'kysely';
import type { Job, PgBoss } from 'pg-boss';
import { kyselyTxAsBossDb, withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase, OutboxEventRow } from '../db/types.js';
import type { OutboxSinkResult } from '../observability/audit-types.js';
import type { OltpTelemetry } from '../observability/otel.js';
import { extractImmutableScopeSnapshot } from '../observability/retraced-publisher.js';
import {
  claimOutboxEvent,
  completeOutboxEvent,
  failOutboxEvent,
  getSinkOutboxBacklogSummary,
  OLTP_OUTBOX_QUEUE,
  releaseOutboxEvent,
} from './outbox-service.js';

export type { OutboxSinkResult };

export interface OutboxDispatchPayload {
  tenantId: string;
  outboxEventId?: string;
}

export type OutboxSinkHandler = (
  event: OutboxEventRow,
  ctx?: { signal?: AbortSignal }
) => Promise<void | OutboxSinkResult>;

export interface OutboxWorkerOptions {
  db: Kysely<OltpDatabase>;
  boss: PgBoss;
  sinks: Record<string, OutboxSinkHandler>;
  leaseMs?: number;
  deliveryTimeoutMs?: number;
  retryBackoffMs?: number;
  maxRetryBackoffMs?: number;
  pollingIntervalSeconds?: number;
  maxConcurrentDeliveries?: number;
  backlogRefreshIntervalMs?: number;
  telemetry?: OltpTelemetry;
  random?: () => number;
}

const STOPPED = Symbol('stopped');

function isValidSinkResult(value: unknown): value is OutboxSinkResult {
  if (typeof value !== 'object' || value === null) return false;
  const status = (value as { status?: unknown }).status;
  return status === 'delivered' || status === 'retry' || status === 'rejected';
}

export class OutboxWorker {
  private readonly db: Kysely<OltpDatabase>;
  private readonly boss: PgBoss;
  private readonly sinks: Record<string, OutboxSinkHandler>;
  private readonly leaseMs: number;
  private readonly deliveryTimeoutMs: number;
  private readonly retryBackoffMs: number;
  private readonly maxRetryBackoffMs: number;
  private readonly pollingIntervalSeconds: number;
  private readonly maxConcurrentDeliveries: number;
  private readonly backlogRefreshIntervalMs: number;
  private readonly telemetry?: OltpTelemetry;
  private readonly random: () => number;
  private workerId: string | null = null;
  private backlogRefreshTimer: NodeJS.Timeout | null = null;
  private pendingBacklogRefreshTimer: NodeJS.Timeout | null = null;
  private refreshInFlight: Promise<void> | null = null;
  private lastBacklogRefreshAt = 0;
  private stopController: AbortController = new AbortController();

  constructor(options: OutboxWorkerOptions) {
    this.db = options.db;
    this.boss = options.boss;
    this.sinks = options.sinks;
    this.leaseMs = Math.max(200, options.leaseMs ?? 30_000);
    const requestedTimeout = options.deliveryTimeoutMs ?? 10_000;
    this.deliveryTimeoutMs = Math.min(
      Math.max(100, requestedTimeout),
      Math.max(100, Math.floor(this.leaseMs * 0.8))
    );
    this.retryBackoffMs = Math.max(0, options.retryBackoffMs ?? 1_000);
    this.maxRetryBackoffMs = Math.max(this.retryBackoffMs, options.maxRetryBackoffMs ?? 60_000);
    this.pollingIntervalSeconds = options.pollingIntervalSeconds ?? 0.5;
    this.maxConcurrentDeliveries = Math.max(1, options.maxConcurrentDeliveries ?? 4);
    this.backlogRefreshIntervalMs = Math.max(100, options.backlogRefreshIntervalMs ?? 15_000);
    this.telemetry = options.telemetry;
    this.random = options.random ?? Math.random;
  }

  async refreshBacklogGauges(): Promise<void> {
    if (!this.telemetry?.enabled) return;
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const run = (async () => {
      try {
        const rows = await getSinkOutboxBacklogSummary(this.db);
        const bySink = new Map(rows.map((r) => [r.sink, r]));
        const allSinks = new Set<string>([...Object.keys(this.sinks), ...bySink.keys()]);
        for (const sink of allSinks) {
          const row = bySink.get(sink);
          this.telemetry?.setOutboxSinkBacklogSnapshot(sink, {
            pending: row?.pendingCount ?? 0,
            processing: row?.processingCount ?? 0,
            deadLetter: row?.deadLetterCount ?? 0,
            oldestPendingAgeMs: row?.oldestPendingAgeMs ?? 0,
          });
        }
      } catch {
        // Best-effort gauge refresh; never fail worker lifecycle.
      } finally {
        this.lastBacklogRefreshAt = Date.now();
        this.refreshInFlight = null;
      }
    })();

    this.refreshInFlight = run;
    return run;
  }

  private scheduleBacklogRefresh(): void {
    if (!this.telemetry?.enabled || this.stopController.signal.aborted) {
      return;
    }
    const elapsed = Date.now() - this.lastBacklogRefreshAt;
    if (elapsed >= this.backlogRefreshIntervalMs) {
      void this.refreshBacklogGauges();
      return;
    }
    if (this.pendingBacklogRefreshTimer) {
      return;
    }
    const delayMs = Math.max(10, this.backlogRefreshIntervalMs - elapsed);
    this.pendingBacklogRefreshTimer = setTimeout(() => {
      this.pendingBacklogRefreshTimer = null;
      if (!this.stopController.signal.aborted) {
        void this.refreshBacklogGauges();
      }
    }, delayMs);
    this.pendingBacklogRefreshTimer.unref?.();
  }

  async start(): Promise<string> {
    this.stopController = new AbortController();
    if (this.telemetry?.enabled) {
      await this.refreshBacklogGauges();
      if (!this.backlogRefreshTimer) {
        this.backlogRefreshTimer = setInterval(() => {
          void this.refreshBacklogGauges();
        }, this.backlogRefreshIntervalMs);
        this.backlogRefreshTimer.unref?.();
      }
    }
    this.workerId = await this.boss.work<OutboxDispatchPayload>(
      OLTP_OUTBOX_QUEUE,
      {
        batchSize: this.maxConcurrentDeliveries,
        pollingIntervalSeconds: this.pollingIntervalSeconds,
      },
      async (jobs: Job<OutboxDispatchPayload>[]) => {
        if (jobs.length <= 1) {
          for (const job of jobs) {
            await this.processSingleDispatch(job.data);
          }
          return;
        }
        await Promise.all(jobs.map((job) => this.processSingleDispatch(job.data)));
      }
    );
    return this.workerId;
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.backlogRefreshTimer) {
      clearInterval(this.backlogRefreshTimer);
      this.backlogRefreshTimer = null;
    }
    if (this.pendingBacklogRefreshTimer) {
      clearTimeout(this.pendingBacklogRefreshTimer);
      this.pendingBacklogRefreshTimer = null;
    }
    if (this.workerId) {
      await this.boss.offWork(OLTP_OUTBOX_QUEUE, { id: this.workerId, wait: true });
      this.workerId = null;
    }
  }

  private computeRetryDelayMs(attempts: number, retryAfterMs?: number): number {
    const serverDelayMs = Math.max(0, Math.min(retryAfterMs ?? 0, 86_400_000));
    if (this.retryBackoffMs === 0) {
      return serverDelayMs;
    }
    const exp = Math.min(
      this.maxRetryBackoffMs,
      Math.max(1, this.retryBackoffMs) * 2 ** Math.min(Math.max(0, attempts - 1), 16)
    );
    const jittered = Math.floor(exp / 2 + this.random() * (exp / 2));
    return Math.max(jittered, serverDelayMs);
  }

  private async scheduleRetryDispatchInTx(
    tx: Transaction<OltpDatabase>,
    event: Pick<OutboxEventRow, 'id' | 'tenant_id' | 'operation_id' | 'sink' | 'attempts'>,
    retryDelayMs: number,
    phase: 'retry' | 'release' = 'retry'
  ): Promise<void> {
    const startAfterSeconds = Math.max(0, Math.ceil(retryDelayMs / 1000));
    await this.boss.send(
      OLTP_OUTBOX_QUEUE,
      {
        tenantId: event.tenant_id,
        outboxEventId: event.id,
        operationId: event.operation_id,
        sink: event.sink,
      },
      {
        db: kyselyTxAsBossDb(tx),
        startAfter: startAfterSeconds,
        singletonKey: `${event.id}:${phase}:${event.attempts}:${crypto.randomUUID()}`,
        retryLimit: 3,
        expireInSeconds: 60,
      }
    );
  }

  private async invokeSinkWithTimeout(
    handler: OutboxSinkHandler,
    event: OutboxEventRow
  ): Promise<OutboxSinkResult> {
    const stopSignal = this.stopController.signal;
    const deadline = AbortSignal.any([
      stopSignal,
      AbortSignal.timeout(this.deliveryTimeoutMs),
    ]);

    const invokePromise = Promise.resolve().then(() => handler(event, { signal: deadline }));
    invokePromise.catch(() => {});

    let onAbort: (() => void) | undefined;
    const abortedPromise = new Promise<typeof STOPPED>((resolve) => {
      onAbort = () => resolve(STOPPED);
      if (deadline.aborted) {
        onAbort();
      } else {
        deadline.addEventListener('abort', onAbort, { once: true });
      }
    });

    try {
      const raw = await Promise.race([invokePromise, abortedPromise]);
      if (raw === STOPPED) {
        return {
          status: 'retry',
          reason: stopSignal.aborted ? 'aborted' : 'timeout',
        };
      }
      if (raw === undefined) {
        return { status: 'delivered' };
      }
      if (isValidSinkResult(raw)) {
        return raw;
      }
      return { status: 'retry', reason: 'unknown_response' };
    } catch {
      return {
        status: 'retry',
        reason: stopSignal.aborted ? 'aborted' : 'sink_error',
      };
    } finally {
      if (onAbort) {
        deadline.removeEventListener('abort', onAbort);
      }
    }
  }

  async processSingleDispatch(
    data: OutboxDispatchPayload
  ): Promise<'delivered' | 'retried' | 'dead_letter' | 'empty' | 'released'> {
    const claimed = await withTenantTransaction(this.db, data.tenantId, (tx) =>
      claimOutboxEvent(tx, {
        tenantId: data.tenantId,
        eventId: data.outboxEventId,
        leaseMs: this.leaseMs,
      })
    );

    if (!claimed) {
      if (data.outboxEventId) {
        const reschedule = await withTenantTransaction(this.db, data.tenantId, async (tx) => {
          const row = await tx
            .selectFrom('outbox_events')
            .select(['id', 'tenant_id', 'operation_id', 'sink', 'attempts', 'status'])
            .where('tenant_id', '=', data.tenantId)
            .where('id', '=', data.outboxEventId!)
            .executeTakeFirst();
          if (row && (row.status === 'pending' || row.status === 'processing')) {
            await this.scheduleRetryDispatchInTx(tx, row, Math.max(1_000, this.retryBackoffMs));
            return true;
          }
          return false;
        });
        if (reschedule) {
          return 'retried';
        }
      }
      return 'empty';
    }

    const { event, leaseToken } = claimed;
    const startMs = Date.now();
    const spanHandle = this.telemetry?.startSpan('outbox.deliver', {
      'outbox.sink': event.sink,
      'outbox.event_type': event.event_type,
      'operation.id': event.operation_id,
      'outbox.attempt': event.attempts,
    });

    const finalizeTelemetry = async (
      outcome: 'delivered' | 'duplicate' | 'retry' | 'dead_letter' | 'released' | 'rejected' | 'claim_lost',
      reason?: string
    ) => {
      const durationMs = Math.max(0, Date.now() - startMs);
      this.telemetry?.recordOutboxDelivery({
        sink: event.sink,
        outcome,
        reason,
        durationMs,
      });
      this.telemetry?.log(
        outcome === 'dead_letter' ? 'error' : outcome === 'retry' ? 'warn' : 'info',
        `outbox.${outcome}`,
        {
          operationId: event.operation_id,
          fields: {
            'outbox.sink': event.sink,
            'outbox.event_type': event.event_type,
            'outbox.attempt': event.attempts,
            ...(reason ? { 'outbox.reason': reason } : {}),
          },
        }
      );
      this.scheduleBacklogRefresh();
      spanHandle?.span.end();
    };

    const scopeCheck = extractImmutableScopeSnapshot(event);
    if (!scopeCheck.ok) {
      const failOutcome = await withTenantTransaction(this.db, data.tenantId, (tx) =>
        failOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          errorMessage: scopeCheck.reason,
          deadLetterImmediately: true,
        })
      );
      await finalizeTelemetry(failOutcome.applied ? 'dead_letter' : 'claim_lost', scopeCheck.reason);
      return 'dead_letter';
    }

    const handler = this.sinks[event.sink];
    if (!handler) {
      const errMessage = `No registered sink handler for sink=${event.sink}`;
      const delayMs = this.computeRetryDelayMs(event.attempts);
      const failOutcome = await withTenantTransaction(this.db, data.tenantId, async (tx) => {
        const res = await failOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          errorMessage: errMessage,
          retryBackoffMs: delayMs,
        });
        if (res.applied && !res.deadLettered) {
          await this.scheduleRetryDispatchInTx(tx, event, delayMs);
        }
        return res;
      });
      const outcome = failOutcome.deadLettered ? 'dead_letter' : 'retried';
      await finalizeTelemetry(
        failOutcome.deadLettered ? 'dead_letter' : 'retry',
        'sink_unconfigured'
      );
      return outcome;
    }

    const sinkResult = await this.invokeSinkWithTimeout(handler, event);

    if (sinkResult.status === 'delivered') {
      const completed = await withTenantTransaction(this.db, data.tenantId, (tx) =>
        completeOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          deliveredRef: sinkResult.receiptId ?? null,
        })
      );
      await finalizeTelemetry(
        completed ? (sinkResult.duplicate ? 'duplicate' : 'delivered') : 'claim_lost'
      );
      return 'delivered';
    }

    if (sinkResult.status === 'retry' && this.stopController.signal.aborted) {
      const released = await withTenantTransaction(this.db, data.tenantId, async (tx) => {
        const wasReleased = await releaseOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
        });
        if (wasReleased) {
          await this.scheduleRetryDispatchInTx(tx, event, 0, 'release');
        }
        return wasReleased;
      });
      await finalizeTelemetry(released ? 'released' : 'claim_lost', sinkResult.reason);
      return 'released';
    }

    if (sinkResult.status === 'rejected') {
      const failOutcome = await withTenantTransaction(this.db, data.tenantId, (tx) =>
        failOutboxEvent(tx, {
          tenantId: data.tenantId,
          eventId: event.id,
          leaseToken,
          errorMessage: sinkResult.reason,
          deadLetterImmediately: true,
        })
      );
      await finalizeTelemetry(
        failOutcome.applied ? 'dead_letter' : 'claim_lost',
        sinkResult.reason
      );
      return 'dead_letter';
    }

    const delayMs = this.computeRetryDelayMs(event.attempts, sinkResult.retryAfterMs);
    const failOutcome = await withTenantTransaction(this.db, data.tenantId, async (tx) => {
      const res = await failOutboxEvent(tx, {
        tenantId: data.tenantId,
        eventId: event.id,
        leaseToken,
        errorMessage: sinkResult.reason,
        retryBackoffMs: delayMs,
      });
      if (res.applied && !res.deadLettered) {
        await this.scheduleRetryDispatchInTx(tx, event, delayMs);
      }
      return res;
    });
    const outcome = failOutcome.deadLettered ? 'dead_letter' : 'retried';
    await finalizeTelemetry(
      failOutcome.deadLettered ? 'dead_letter' : 'retry',
      sinkResult.reason
    );
    return outcome;
  }
}
