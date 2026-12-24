import type { Kysely } from 'kysely';
import type { Job, PgBoss } from 'pg-boss';
import type { OltpDatabase } from '../db/types.js';
import type { AiModelRuntime } from '../domain/ai-egress-guard.js';
import { OLTP_AI_CLASSIFY_QUEUE } from '../domain/folder-ai-policy.js';
import type { OutboxCapacityPolicy } from '../observability/audit-types.js';
import type { OltpTelemetry } from '../observability/otel.js';
import {
  processAiClassificationJob,
  type AiClassifyQueuePayload,
} from '../repositories/folder-ai-policy-repository.js';

export interface AiClassificationWorkerOptions {
  db: Kysely<OltpDatabase>;
  boss: PgBoss;
  aiRuntime: AiModelRuntime;
  pollingIntervalSeconds?: number;
  batchSize?: number;
  telemetry?: OltpTelemetry;
  auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
}

/**
 * Background worker draining `oltp.ai.classify` jobs.
 * Always re-reads live tenant/ancestor/folder policy and file state before calling any model,
 * re-enqueues remaining jobs on graceful shutdown, and schedules retries for transient failures.
 */
export class AiClassificationWorker {
  private readonly db: Kysely<OltpDatabase>;
  private readonly boss: PgBoss;
  private readonly aiRuntime: AiModelRuntime;
  private readonly pollingIntervalSeconds: number;
  private readonly batchSize: number;
  private readonly telemetry?: OltpTelemetry;
  private readonly auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  private workerId: string | null = null;
  private stopController: AbortController = new AbortController();

  constructor(options: AiClassificationWorkerOptions) {
    this.db = options.db;
    this.boss = options.boss;
    this.aiRuntime = options.aiRuntime;
    this.pollingIntervalSeconds = options.pollingIntervalSeconds ?? 2;
    this.batchSize = Math.max(1, options.batchSize ?? 1);
    this.telemetry = options.telemetry;
    this.auditCapacityPolicy = options.auditCapacityPolicy;
  }

  async start(): Promise<string> {
    this.stopController = new AbortController();
    this.workerId = await this.boss.work<AiClassifyQueuePayload>(
      OLTP_AI_CLASSIFY_QUEUE,
      {
        batchSize: this.batchSize,
        pollingIntervalSeconds: this.pollingIntervalSeconds,
      },
      async (jobs: Job<AiClassifyQueuePayload>[]) => {
        for (let i = 0; i < jobs.length; i += 1) {
          if (this.stopController.signal.aborted) {
            let firstErr: unknown = null;
            for (const remaining of jobs.slice(i)) {
              const remTenant = remaining.data?.tenantId?.trim();
              const remJob = remaining.data?.jobId?.trim();
              if (!remTenant || !remJob) continue;
              try {
                await this.boss.send(
                  OLTP_AI_CLASSIFY_QUEUE,
                  { tenantId: remTenant, jobId: remJob },
                  {
                    startAfter: 5,
                    singletonKey: `ai-classify:${remTenant}:${remJob}:shutdown:${Date.now()}`,
                    retryLimit: 3,
                    expireInSeconds: 120,
                  }
                );
              } catch (err) {
                firstErr ??= err;
              }
            }
            if (firstErr !== null) {
              throw firstErr;
            }
            break;
          }

          const job = jobs[i]!;
          const tenantId = job.data?.tenantId?.trim();
          const jobId = job.data?.jobId?.trim();
          if (!tenantId || !jobId) {
            continue;
          }
          const res = await processAiClassificationJob(
            this.db,
            {
              boss: this.boss,
              aiRuntime: this.aiRuntime,
              auditCapacityPolicy: this.auditCapacityPolicy,
            },
            { tenantId, jobId }
          );
          this.telemetry?.log(
            res.status === 'failed' ? 'error' : 'info',
            'ai.classification.job',
            {
              fields: {
                status: res.status,
                decisionReason: res.decisionReason,
                routeId: res.routeId ?? 'none',
              },
            }
          );
          if (res.retryable) {
            await this.boss.send(
              OLTP_AI_CLASSIFY_QUEUE,
              { tenantId, jobId },
              {
                startAfter: res.delaySeconds ?? 5,
                singletonKey: `ai-classify:${tenantId}:${jobId}:retry:${Date.now()}`,
                retryLimit: 3,
                expireInSeconds: 120,
              }
            );
          }
        }
      }
    );
    return this.workerId;
  }

  async stop(): Promise<void> {
    this.stopController.abort();
    if (this.workerId) {
      await this.boss.offWork(OLTP_AI_CLASSIFY_QUEUE, { id: this.workerId, wait: true });
      this.workerId = null;
    }
  }
}
