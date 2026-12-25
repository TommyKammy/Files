import type { Kysely } from 'kysely';
import type { Job, PgBoss } from 'pg-boss';
import type { OltpDatabase } from '../db/types.js';
import { OLTP_RETENTION_PURGE_QUEUE } from '../domain/version-retention.js';
import type { OutboxCapacityPolicy } from '../observability/audit-types.js';
import type { OltpTelemetry } from '../observability/otel.js';
import type { SyncObjectStore } from '../repositories/sync-object-store.js';
import { drainStorageBlobDeletions } from '../repositories/cas-repository.js';
import { runScheduledTrashPurgeCycle } from '../repositories/version-retention-repository.js';
import { withTenantTransaction } from '../db/connection.js';

export interface RetentionPurgeQueuePayload {
  tenantId: string;
  actorId?: string;
  maxItems?: number;
}

export interface RetentionPurgeWorkerOptions {
  db: Kysely<OltpDatabase>;
  boss: PgBoss;
  store?: SyncObjectStore;
  pollingIntervalSeconds?: number;
  batchSize?: number;
  telemetry?: OltpTelemetry;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

/**
 * Background worker draining `oltp.retention.purge` jobs.
 * Runs the unified `runScheduledTrashPurgeCycle` under an active tenant admin principal
 * and drains any resulting legacy/note-attachment tombstones when an object store is configured.
 */
export class RetentionPurgeWorker {
  private readonly db: Kysely<OltpDatabase>;
  private readonly boss: PgBoss;
  private readonly store?: SyncObjectStore;
  private readonly pollingIntervalSeconds: number;
  private readonly batchSize: number;
  private readonly telemetry?: OltpTelemetry;
  private readonly auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  private workerId: string | null = null;
  private stopController: AbortController = new AbortController();

  constructor(options: RetentionPurgeWorkerOptions) {
    this.db = options.db;
    this.boss = options.boss;
    this.store = options.store;
    this.pollingIntervalSeconds = options.pollingIntervalSeconds ?? 5;
    this.batchSize = Math.max(1, options.batchSize ?? 1);
    this.telemetry = options.telemetry;
    this.auditCapacityPolicy = options.auditCapacityPolicy;
  }

  async start(): Promise<string> {
    this.stopController = new AbortController();
    this.workerId = await this.boss.work<RetentionPurgeQueuePayload>(
      OLTP_RETENTION_PURGE_QUEUE,
      {
        batchSize: this.batchSize,
        pollingIntervalSeconds: this.pollingIntervalSeconds,
      },
      async (jobs: Job<RetentionPurgeQueuePayload>[]) => {
        for (const job of jobs) {
          if (this.stopController.signal.aborted) {
            break;
          }
          const tenantId = job.data?.tenantId?.trim();
          if (!tenantId) {
            continue;
          }

          const actor = await withTenantTransaction(this.db, tenantId, (tx) => {
            let q = tx
              .selectFrom('users')
              .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
              .where('tenant_id', '=', tenantId)
              .where('status', '=', 'active')
              .where('user_type', '!=', 'guest')
              .where('role', 'in', ['sys_admin', 'sec_admin']);
            if (job.data?.actorId?.trim()) {
              q = q.where('id', '=', job.data.actorId.trim());
            }
            return q.orderBy('created_at', 'asc').executeTakeFirst();
          });

          if (!actor) {
            this.telemetry?.log('info', 'retention.purge.skipped_no_admin', {
              fields: { tenantId },
            });
            continue;
          }

          const res = await runScheduledTrashPurgeCycle(
            this.db,
            {
              id: actor.id,
              tenantId: actor.tenant_id,
              email: actor.email,
              role: actor.role,
              userType: actor.user_type,
              status: actor.status,
            },
            {
              boss: this.boss,
              syncObjectStore: this.store,
              auditCapacityPolicy: this.auditCapacityPolicy,
              maxItems: job.data?.maxItems,
            }
          );

          if (this.store && res.purgedCount > 0) {
            await drainStorageBlobDeletions(this.db, this.store, tenantId, {
              limit: Math.max(20, res.purgedCount),
            }).catch(() => undefined);
          }

          this.telemetry?.log('info', 'retention.purge.cycle', {
            fields: {
              tenantId,
              purgedCount: res.purgedCount,
              skippedCount: res.skippedCount,
              rejectedCount: res.rejectedCount,
              status: res.status,
            },
          });
        }
      }
    );
    return this.workerId;
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.workerId) {
      await this.boss.offWork(OLTP_RETENTION_PURGE_QUEUE, { id: this.workerId, wait: true });
      this.workerId = null;
    }
  }
}
