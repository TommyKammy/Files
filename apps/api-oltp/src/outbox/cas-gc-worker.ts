import { sql, type Kysely } from 'kysely';
import type { Job, PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import { OLTP_CAS_GC_QUEUE } from '../domain/cas.js';
import type { OutboxCapacityPolicy } from '../observability/audit-types.js';
import type { OltpTelemetry } from '../observability/otel.js';
import {
  MAX_TOMBSTONE_DELETE_ATTEMPTS,
  runTenantCasGcCycle,
  type CasGcCycleResult,
} from '../repositories/cas-repository.js';
import type { NoteAttachmentStore, SyncObjectStore } from '../repositories/sync-object-store.js';

export interface CasGcJobPayload {
  tenantId: string;
}

export interface CasGcWorkerOptions {
  db: Kysely<OltpDatabase>;
  boss: PgBoss;
  store: SyncObjectStore;
  noteAttachmentStore?: Pick<NoteAttachmentStore, 'deleteObject'>;
  pollingIntervalSeconds?: number;
  batchSize?: number;
  telemetry?: OltpTelemetry;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

/**
 * Background worker draining `oltp.cas.gc` jobs via two-phase race-free CAS GC.
 * Automatically reschedules remaining eligible/future blobs and retryable tombstones
 * so `policy: 'stately'` deduplication never strands work (`H-5`).
 */
export class CasGcWorker {
  private readonly db: Kysely<OltpDatabase>;
  private readonly boss: PgBoss;
  private readonly store: SyncObjectStore;
  private readonly noteAttachmentStore?: Pick<NoteAttachmentStore, 'deleteObject'>;
  private readonly pollingIntervalSeconds: number;
  private readonly batchSize: number;
  private readonly telemetry?: OltpTelemetry;
  private readonly auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  private workerId: string | null = null;
  private stopController: AbortController = new AbortController();

  constructor(options: CasGcWorkerOptions) {
    this.db = options.db;
    this.boss = options.boss;
    this.store = options.store;
    this.noteAttachmentStore = options.noteAttachmentStore;
    this.pollingIntervalSeconds = options.pollingIntervalSeconds ?? 5;
    this.batchSize = Math.max(1, options.batchSize ?? 1);
    this.telemetry = options.telemetry;
    this.auditCapacityPolicy = options.auditCapacityPolicy;
  }

  async start(): Promise<string> {
    this.stopController = new AbortController();
    this.workerId = await this.boss.work<CasGcJobPayload>(
      OLTP_CAS_GC_QUEUE,
      {
        batchSize: this.batchSize,
        pollingIntervalSeconds: this.pollingIntervalSeconds,
      },
      async (jobs: Job<CasGcJobPayload>[]) => {
        for (let i = 0; i < jobs.length; i += 1) {
          if (this.stopController.signal.aborted) {
            let firstEnqueueErr: unknown = null;
            for (const remaining of jobs.slice(i)) {
              const remTenantId = remaining.data?.tenantId?.trim();
              if (!remTenantId) {
                continue;
              }
              try {
                await this.enqueueTenantGcJob(remTenantId, 5);
              } catch (err) {
                firstEnqueueErr ??= err;
              }
            }
            if (firstEnqueueErr !== null) {
              throw firstEnqueueErr;
            }
            break;
          }
          const job = jobs[i]!;
          const tenantId = job.data?.tenantId?.trim();
          if (!tenantId) {
            continue;
          }
          await this.processTenant(tenantId);
        }
      }
    );
    return this.workerId;
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.workerId) {
      await this.boss.offWork(OLTP_CAS_GC_QUEUE, { id: this.workerId, wait: true });
      this.workerId = null;
    }
  }

  async computeNextScheduleSeconds(tenantId: string): Promise<number | null> {
    const canDeleteNoteAtt = Boolean(this.noteAttachmentStore?.deleteObject);
    const check = await withTenantTransaction(this.db, tenantId, async (tx) => {
      const pending = await sql<{
        has_eligible_now: boolean;
        has_retryable_tombstone: boolean;
        next_eligible_delay_secs: string | null;
      }>`
        SELECT
          EXISTS (
            SELECT 1
              FROM storage_blobs
             WHERE tenant_id = ${tenantId}
               AND ref_count = 0
               AND gc_eligible_at IS NOT NULL
               AND gc_eligible_at <= now()
          ) AS has_eligible_now,
          EXISTS (
            SELECT 1
              FROM storage_blob_deletions
             WHERE tenant_id = ${tenantId}
               AND (
                 store_kind = 'sync'
                 OR (store_kind = 'note_attachment' AND ${canDeleteNoteAtt}::boolean = true)
               )
               AND (
                 (status IN ('pending', 'failed') AND attempts < ${MAX_TOMBSTONE_DELETE_ATTEMPTS})
                 OR (status = 'processing' AND (lease_expires_at IS NULL OR lease_expires_at <= now()))
               )
          ) AS has_retryable_tombstone,
          (
            SELECT CASE
              WHEN LEAST(
                (
                  SELECT MIN(gc_eligible_at)
                    FROM storage_blobs
                   WHERE tenant_id = ${tenantId}
                     AND ref_count = 0
                     AND gc_eligible_at IS NOT NULL
                     AND gc_eligible_at > now()
                ),
                (
                  SELECT MIN(lease_expires_at)
                    FROM storage_blob_deletions
                   WHERE tenant_id = ${tenantId}
                     AND (
                       store_kind = 'sync'
                       OR (store_kind = 'note_attachment' AND ${canDeleteNoteAtt}::boolean = true)
                     )
                     AND status = 'processing'
                     AND lease_expires_at IS NOT NULL
                     AND lease_expires_at > now()
                )
              ) IS NULL THEN NULL
              ELSE GREATEST(
                1,
                CEIL(
                  EXTRACT(
                    EPOCH FROM (
                      LEAST(
                        (
                          SELECT MIN(gc_eligible_at)
                            FROM storage_blobs
                           WHERE tenant_id = ${tenantId}
                             AND ref_count = 0
                             AND gc_eligible_at IS NOT NULL
                             AND gc_eligible_at > now()
                        ),
                        (
                          SELECT MIN(lease_expires_at)
                            FROM storage_blob_deletions
                           WHERE tenant_id = ${tenantId}
                             AND (
                               store_kind = 'sync'
                               OR (store_kind = 'note_attachment' AND ${canDeleteNoteAtt}::boolean = true)
                             )
                             AND status = 'processing'
                             AND lease_expires_at IS NOT NULL
                             AND lease_expires_at > now()
                        )
                      ) - now()
                    )
                  )
                )
              )::text
            END
          ) AS next_eligible_delay_secs
      `.execute(tx);
      return pending.rows[0];
    });
    if (!check) {
      return null;
    }
    if (check.has_retryable_tombstone) {
      return 10;
    }
    if (check.has_eligible_now) {
      return 5;
    }
    if (check.next_eligible_delay_secs !== null) {
      const parsed = Number.parseInt(check.next_eligible_delay_secs, 10);
      if (Number.isSafeInteger(parsed) && parsed >= 1) {
        return parsed;
      }
    }
    return null;
  }

  private async enqueueTenantGcJob(tenantId: string, startAfter: number): Promise<void> {
    await this.boss.send(
      OLTP_CAS_GC_QUEUE,
      { tenantId },
      {
        startAfter,
        singletonKey: `cas-gc:${tenantId}`,
        retryLimit: 3,
        expireInSeconds: 120,
      }
    );
  }

  async processTenant(
    tenantId: string,
    options?: { ignoreGracePeriod?: boolean; limit?: number; now?: Date; reschedule?: boolean }
  ): Promise<CasGcCycleResult> {
    const result = await runTenantCasGcCycle(
      this.db,
      this.store,
      tenantId,
      {
        limit: options?.limit,
        now: options?.now,
        ignoreGracePeriod: options?.ignoreGracePeriod,
        auditCapacityPolicy: this.auditCapacityPolicy,
        signal: this.stopController.signal,
        noteAttachmentStore: this.noteAttachmentStore,
      },
      this.boss
    );
    this.telemetry?.log(result.phase2.deadLetteredCount > 0 ? 'error' : 'info', 'cas.gc.cycle', {
      fields: {
        reclaimedCount: result.phase1.reclaimedCount,
        reclaimedBytes: result.phase1.reclaimedBytes,
        deletedCount: result.phase2.deletedCount,
        failedCount: result.phase2.failedCount,
        deadLetteredCount: result.phase2.deadLetteredCount,
        healedCount: result.phase1.healedCount,
      },
    });

    if (options?.reschedule !== false) {
      const aborted = this.stopController.signal.aborted;
      const nextDelaySecs = aborted
        ? await this.computeNextScheduleSeconds(tenantId).catch(() => 5)
        : await this.computeNextScheduleSeconds(tenantId).catch(() => null);
      if (nextDelaySecs !== null) {
        try {
          await this.enqueueTenantGcJob(tenantId, nextDelaySecs);
        } catch (err) {
          // On shutdown abort, surface enqueue failure so pg-boss retries the current job
          // rather than acknowledging it as completed with stranded DB work.
          if (aborted) {
            throw err;
          }
        }
      }
    }
    return result;
  }
}
