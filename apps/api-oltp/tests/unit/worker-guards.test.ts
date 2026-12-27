import { describe, expect, it, vi, beforeEach } from 'vitest';
import type { PgBoss } from 'pg-boss';
import type { Kysely } from 'kysely';
import type { OltpDatabase } from '../../src/db/types.js';
import type { AiModelRuntime } from '../../src/domain/ai-egress-guard.js';
import type { SyncObjectStore } from '../../src/repositories/sync-object-store.js';

const mockProcessAiJob = vi.fn();
const mockRunCasGcCycle = vi.fn();
const mockRunRetentionPurgeCycle = vi.fn();
const mockWithTenantTx = vi.fn();
const mockClaimOutboxEvent = vi.fn();
const mockFailOutboxEvent = vi.fn();
const mockCompleteOutboxEvent = vi.fn();
const mockReleaseOutboxEvent = vi.fn();

vi.mock('../../src/outbox/outbox-service.js', () => ({
  OLTP_OUTBOX_QUEUE: 'oltp.outbox.dispatch',
  claimOutboxEvent: (...args: unknown[]) => mockClaimOutboxEvent(...args),
  failOutboxEvent: (...args: unknown[]) => mockFailOutboxEvent(...args),
  completeOutboxEvent: (...args: unknown[]) => mockCompleteOutboxEvent(...args),
  releaseOutboxEvent: (...args: unknown[]) => mockReleaseOutboxEvent(...args),
  getSinkOutboxBacklogSummary: vi.fn(async () => []),
}));

vi.mock('../../src/repositories/folder-ai-policy-repository.js', () => ({
  processAiClassificationJob: (...args: unknown[]) => mockProcessAiJob(...args),
}));

vi.mock('../../src/repositories/cas-repository.js', () => ({
  MAX_TOMBSTONE_DELETE_ATTEMPTS: 5,
  runTenantCasGcCycle: (...args: unknown[]) => mockRunCasGcCycle(...args),
  drainStorageBlobDeletions: vi.fn(async () => undefined),
}));

vi.mock('../../src/repositories/version-retention-repository.js', () => ({
  runScheduledTrashPurgeCycle: (...args: unknown[]) => mockRunRetentionPurgeCycle(...args),
}));

vi.mock('../../src/db/connection.js', () => ({
  withTenantTransaction: (...args: unknown[]) => mockWithTenantTx(...args),
  kyselyTxAsBossDb: () => ({ executeSql: async () => ({ rows: [] }) }),
}));

import { AiClassificationWorker } from '../../src/outbox/ai-classification-worker.js';
import { CasGcWorker } from '../../src/outbox/cas-gc-worker.js';
import { RetentionPurgeWorker } from '../../src/outbox/retention-purge-worker.js';
import { OutboxWorker } from '../../src/outbox/outbox-worker.js';

function createMockBoss() {
  let workHandler: ((jobs: Array<{ data: unknown }>) => Promise<void>) | null = null;
  const send = vi.fn<(...args: unknown[]) => Promise<string>>(async () => 'job-id');
  const offWork = vi.fn(async () => undefined);
  const work = vi.fn(async (_queue: string, _opts: unknown, handler: (jobs: Array<{ data: unknown }>) => Promise<void>) => {
    workHandler = handler;
    return 'worker-1';
  });
  return {
    boss: { work, send, offWork } as unknown as PgBoss,
    send,
    offWork,
    invoke: async (jobs: Array<{ data: unknown }>) => {
      if (!workHandler) throw new Error('worker handler not registered');
      await workHandler(jobs);
    },
  };
}

describe('Background worker fail-closed guards (Issue #51 / C-12d)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockProcessAiJob.mockResolvedValue({ status: 'completed', decisionReason: 'ok', retryable: false });
    mockRunCasGcCycle.mockResolvedValue({ deletedBlobs: 0, deletedTombstones: 0, failedTombstones: 0 });
    mockRunRetentionPurgeCycle.mockResolvedValue({ purgedCount: 0, skippedCount: 0, rejectedCount: 0, status: 'completed' });
    mockWithTenantTx.mockImplementation(async (_db: unknown, _tenantId: string, fn: (tx: unknown) => Promise<unknown>) =>
      fn({
        selectFrom: () => ({
          select: () => ({
            where: function () { return this; },
            orderBy: function () { return this; },
            executeTakeFirst: async () => null,
          }),
        }),
      })
    );
  });

  describe('AiClassificationWorker', () => {
    it('skips malformed jobs missing tenantId or jobId', async () => {
      const m = createMockBoss();
      const worker = new AiClassificationWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        aiRuntime: {} as AiModelRuntime,
      });
      await worker.start();
      await m.invoke([
        { data: { tenantId: '', jobId: 'j1' } },
        { data: { tenantId: 't1', jobId: '' } },
        { data: { tenantId: 't1', jobId: 'j-valid' } },
      ]);
      expect(mockProcessAiJob).toHaveBeenCalledTimes(1);
      expect(mockProcessAiJob.mock.calls[0]?.[2]).toEqual({ tenantId: 't1', jobId: 'j-valid' });
    });

    it('stops on abort, skips malformed remaining jobs, and re-enqueues valid ones', async () => {
      const m = createMockBoss();
      const worker = new AiClassificationWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        aiRuntime: {} as AiModelRuntime,
      });
      await worker.start();
      mockProcessAiJob.mockImplementationOnce(async () => {
        await worker.stop();
        return { status: 'completed', decisionReason: 'ok', retryable: false };
      });
      await m.invoke([
        { data: { tenantId: 't1', jobId: 'j1' } },
        { data: { tenantId: '', jobId: 'j-bad' } },
        { data: { tenantId: 't1', jobId: 'j2' } },
      ]);
      expect(mockProcessAiJob).toHaveBeenCalledTimes(1);
      expect(m.send).toHaveBeenCalledTimes(1);
      expect(m.send.mock.calls[0]?.[1]).toEqual({ tenantId: 't1', jobId: 'j2' });
    });

    it('rethrows the first re-enqueue error encountered during graceful abort', async () => {
      const m = createMockBoss();
      m.send.mockRejectedValueOnce(new Error('enqueue_boom'));
      const worker = new AiClassificationWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        aiRuntime: {} as AiModelRuntime,
      });
      await worker.start();
      await worker.stop();
      await expect(
        m.invoke([{ data: { tenantId: 't1', jobId: 'j1' } }])
      ).rejects.toThrow('enqueue_boom');
    });
  });

  describe('CasGcWorker', () => {
    it('skips malformed jobs missing tenantId', async () => {
      const m = createMockBoss();
      const worker = new CasGcWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        store: {} as SyncObjectStore,
      });
      const spy = vi.spyOn(worker as unknown as { processTenant: (id: string) => Promise<void> }, 'processTenant')
        .mockResolvedValue(undefined);
      await worker.start();
      await m.invoke([
        { data: { tenantId: '   ' } },
        { data: { tenantId: 't-valid' } },
      ]);
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenCalledWith('t-valid');
    });

    it('stops on abort, skips blank remaining tenantId, and re-enqueues valid tenants', async () => {
      const m = createMockBoss();
      const worker = new CasGcWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        store: {} as SyncObjectStore,
      });
      const spy = vi.spyOn(worker as unknown as { processTenant: (id: string) => Promise<void> }, 'processTenant')
        .mockImplementationOnce(async () => {
          await worker.stop();
        });
      await worker.start();
      await m.invoke([
        { data: { tenantId: 't1' } },
        { data: { tenantId: '' } },
        { data: { tenantId: 't2' } },
      ]);
      expect(spy).toHaveBeenCalledTimes(1);
      expect(m.send).toHaveBeenCalledTimes(1);
      expect(m.send.mock.calls[0]?.[1]).toEqual({ tenantId: 't2' });
    });

    it('rethrows the first re-enqueue error during graceful abort', async () => {
      const m = createMockBoss();
      m.send.mockRejectedValueOnce(new Error('cas_enqueue_boom'));
      const worker = new CasGcWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        store: {} as SyncObjectStore,
      });
      await worker.start();
      await worker.stop();
      await expect(m.invoke([{ data: { tenantId: 't1' } }])).rejects.toThrow('cas_enqueue_boom');
    });

    it('returns null from computeNextScheduleSeconds when query returns no row (cas-gc-worker.ts:196)', async () => {
      mockWithTenantTx.mockResolvedValueOnce(undefined);
      const m = createMockBoss();
      const worker = new CasGcWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        store: {} as SyncObjectStore,
      });
      await expect(worker.computeNextScheduleSeconds('t1')).resolves.toBeNull();
    });
  });

  describe('RetentionPurgeWorker', () => {
    it('skips missing tenantId and skips tenants with no active admin', async () => {
      const m = createMockBoss();
      const worker = new RetentionPurgeWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
      });
      await worker.start();
      await m.invoke([
        { data: { tenantId: '' } },
        { data: { tenantId: 't-no-admin' } },
      ]);
      expect(mockWithTenantTx).toHaveBeenCalledTimes(1);
      expect(mockRunRetentionPurgeCycle).not.toHaveBeenCalled();
    });

    it('breaks out of batch loop immediately when stopped', async () => {
      const m = createMockBoss();
      const worker = new RetentionPurgeWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
      });
      await worker.start();
      await worker.stop();
      await m.invoke([{ data: { tenantId: 't1' } }]);
      expect(mockWithTenantTx).not.toHaveBeenCalled();
    });
  });

  describe('OutboxWorker', () => {
    it('returns retry/aborted when stop() fires while sink invocation is pending', async () => {
      const m = createMockBoss();
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: {},
        deliveryTimeoutMs: 5_000,
      });
      await worker.start();
      const invokeSink = (
        worker as unknown as {
          invokeSinkWithTimeout: (
            handler: (event: unknown, ctx: { signal: AbortSignal }) => Promise<unknown>,
            event: unknown
          ) => Promise<{ status: string; reason?: string }>;
        }
      ).invokeSinkWithTimeout.bind(worker);

      const resPromise = invokeSink(
        () => new Promise(() => { /* never resolves */ }),
        { id: 'e1' }
      );
      await worker.stop();
      const res = await resPromise;
      expect(res).toEqual({ status: 'retry', reason: 'aborted' });
    });

    it('dead-letters immediately when stored scope snapshot fails tenant validation', async () => {
      mockClaimOutboxEvent.mockResolvedValueOnce({
        leaseToken: 'lease-1',
        event: {
          id: 'evt-bad-scope',
          tenant_id: 'tenant-a',
          operation_id: 'op-1',
          sink: 'retraced',
          event_type: 'file.uploaded',
          attempts: 1,
          scope_snapshot_json: { tenantId: 'tenant-b' },
          payload_json: {},
        },
      });
      mockFailOutboxEvent.mockResolvedValueOnce({ applied: true, deadLettered: true });
      const m = createMockBoss();
      const sinkSpy = vi.fn(async () => ({ status: 'delivered' as const }));
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: { retraced: sinkSpy },
      });
      const dispatch = (
        worker as unknown as {
          processSingleDispatch: (data: { tenantId: string; outboxEventId?: string }) => Promise<string>;
        }
      ).processSingleDispatch.bind(worker);

      const outcome = await dispatch({ tenantId: 'tenant-a', outboxEventId: 'evt-bad-scope' });
      expect(outcome).toBe('dead_letter');
      expect(sinkSpy).not.toHaveBeenCalled();
      expect(mockFailOutboxEvent).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          tenantId: 'tenant-a',
          eventId: 'evt-bad-scope',
          errorMessage: 'stored_invalid_scope',
          deadLetterImmediately: true,
        })
      );
    });

    it('dead-letters immediately when sink returns rejected', async () => {
      mockClaimOutboxEvent.mockResolvedValueOnce({
        leaseToken: 'lease-2',
        event: {
          id: 'evt-rejected',
          tenant_id: 'tenant-a',
          operation_id: 'op-2',
          sink: 'retraced',
          event_type: 'file.uploaded',
          attempts: 1,
          scope_snapshot_json: { tenantId: 'tenant-a', targetType: 'file', targetId: 'f1' },
          payload_json: {},
        },
      });
      mockFailOutboxEvent.mockResolvedValueOnce({ applied: true, deadLettered: true });
      const m = createMockBoss();
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: {
          retraced: async () => ({ status: 'rejected', reason: 'invalid_event' }),
        },
      });
      const dispatch = (
        worker as unknown as {
          processSingleDispatch: (data: { tenantId: string; outboxEventId?: string }) => Promise<string>;
        }
      ).processSingleDispatch.bind(worker);

      const outcome = await dispatch({ tenantId: 'tenant-a', outboxEventId: 'evt-rejected' });
      expect(outcome).toBe('dead_letter');
      expect(mockFailOutboxEvent).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          tenantId: 'tenant-a',
          eventId: 'evt-rejected',
          errorMessage: 'invalid_event',
          deadLetterImmediately: true,
        })
      );
    });

    it('reschedules pending/processing event when claim returns null (outbox-worker.ts:305)', async () => {
      mockClaimOutboxEvent.mockResolvedValueOnce(null);
      mockWithTenantTx
        .mockImplementationOnce(async (_db: unknown, _tenantId: string, fn: (tx: unknown) => Promise<unknown>) => fn({}))
        .mockImplementationOnce(async (_db: unknown, _tenantId: string, fn: (tx: unknown) => Promise<unknown>) =>
          fn({
            selectFrom: () => ({
              select: () => ({
                where: function () { return this; },
                executeTakeFirst: async () => ({
                  id: 'evt-p',
                  tenant_id: 'tenant-a',
                  operation_id: 'op-p',
                  sink: 'retraced',
                  attempts: 1,
                  status: 'pending',
                }),
              }),
            }),
          })
        );
      const m = createMockBoss();
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: {},
      });
      const dispatch = (
        worker as unknown as {
          processSingleDispatch: (data: { tenantId: string; outboxEventId?: string }) => Promise<string>;
        }
      ).processSingleDispatch.bind(worker);

      const outcome = await dispatch({ tenantId: 'tenant-a', outboxEventId: 'evt-p' });
      expect(outcome).toBe('retried');
      expect(m.send).toHaveBeenCalledTimes(1);
    });

    it('fails/dead-letters event when sink handler is unregistered (outbox-worker.ts:365)', async () => {
      mockClaimOutboxEvent.mockResolvedValueOnce({
        leaseToken: 'lease-3',
        event: {
          id: 'evt-nosink',
          tenant_id: 'tenant-a',
          operation_id: 'op-3',
          sink: 'unregistered_sink',
          event_type: 'file.uploaded',
          attempts: 1,
          scope_snapshot_json: { tenantId: 'tenant-a', targetType: 'file', targetId: 'f1' },
          payload_json: {},
        },
      });
      mockFailOutboxEvent.mockResolvedValueOnce({ applied: true, deadLettered: true });
      const m = createMockBoss();
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: {},
      });
      const dispatch = (
        worker as unknown as {
          processSingleDispatch: (data: { tenantId: string; outboxEventId?: string }) => Promise<string>;
        }
      ).processSingleDispatch.bind(worker);

      const outcome = await dispatch({ tenantId: 'tenant-a', outboxEventId: 'evt-nosink' });
      expect(outcome).toBe('dead_letter');
      expect(mockFailOutboxEvent).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({
          tenantId: 'tenant-a',
          eventId: 'evt-nosink',
          errorMessage: 'No registered sink handler for sink=unregistered_sink',
        })
      );
    });

    it('suppresses backlog refresh scheduling when telemetry disabled or worker stopped (outbox-worker.ts:124)', async () => {
      const m = createMockBoss();
      const worker = new OutboxWorker({
        db: {} as Kysely<OltpDatabase>,
        boss: m.boss,
        sinks: {},
        telemetry: { enabled: true } as never,
      });
      await worker.start();
      await worker.stop();
      const schedule = (worker as unknown as { scheduleBacklogRefresh: () => void }).scheduleBacklogRefresh.bind(worker);
      schedule();
      expect((worker as unknown as { pendingBacklogRefreshTimer: unknown }).pendingBacklogRefreshTimer).toBeNull();
    });
  });
});
