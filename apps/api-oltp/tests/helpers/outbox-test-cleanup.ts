import net from 'node:net';
import { Kysely, PostgresDialect } from 'kysely';
import { Pool, type PoolClient, type PoolConfig } from 'pg';
import type { PgBoss } from 'pg-boss';
import type { OltpDatabase } from '../../src/db/types.js';
import type { OutboxWorker } from '../../src/outbox/outbox-worker.js';

export const DEFAULT_WORKER_STOP_DEADLINE_MS = 2_000;
export const DEFAULT_BOSS_STOP_DEADLINE_MS = 5_000;
export const DEFAULT_DB_CLOSE_DEADLINE_MS = 2_000;
const BOSS_SETTLE_AFTER_ABORT_MS = 500;

export interface CancellablePoolOptions {
  statementTimeoutMs?: number;
  queryTimeoutMs?: number;
  connectionTimeoutMs?: number;
  dbCloseDeadlineMs?: number;
  max?: number;
  stream?: PoolConfig['stream'];
}

export interface CancellablePgBossDb {
  executeSql(text: string, values?: unknown[]): Promise<{ rows: any[] }>;
  abortActiveQueries(reason?: Error): void;
  close(deadlineMs?: number): Promise<void>;
}

export interface CancellableOltpTestDb {
  db: Kysely<OltpDatabase>;
  abortActiveConnections(reason?: Error): void;
  close(deadlineMs?: number): Promise<void>;
}

export interface RegisterBossCleanupOptions {
  worker?: Pick<OutboxWorker, 'stop'>;
  bossDb?: Pick<CancellablePgBossDb, 'abortActiveQueries' | 'close'>;
  appDb?: Pick<CancellableOltpTestDb, 'abortActiveConnections' | 'close'>;
  workerStopDeadlineMs?: number;
  bossStopDeadlineMs?: number;
  dbCloseDeadlineMs?: number;
}

type BossLifecycleTarget = Pick<PgBoss, 'stop'> & {
  on?: (event: 'error', listener: (err: unknown) => void) => unknown;
  off?: (event: 'error', listener: (err: unknown) => void) => unknown;
};

interface TrackableStream {
  destroyed?: boolean;
  closed?: boolean;
  on?: (event: 'error' | 'close', listener: (...args: any[]) => void) => unknown;
  once?: (event: 'close', listener: (...args: any[]) => void) => unknown;
  destroy?: (error?: Error) => void;
}

const errorGuardedClients = new WeakSet<PoolClient>();
const errorGuardedStreams = new WeakSet<object>();

const CANCELLATION_SUFFIX_RE =
  /^ \((?:Queue: [^,()\s]+, Worker: [^,()\s]+|queue=[^,()\s]+, worker=[^,()\s]+)\)$/;

function isExactCancellationMessage(
  message: string,
  expectedReasons: ReadonlySet<string>
): boolean {
  for (const reason of expectedReasons) {
    if (reason.length === 0) continue;
    if (message === reason) {
      return true;
    }
    if (message.startsWith(`${reason} (`)) {
      const suffix = message.slice(reason.length);
      if (CANCELLATION_SUFFIX_RE.test(suffix)) {
        return true;
      }
    }
  }
  return false;
}

function toError(err: unknown): Error {
  if (err instanceof Error) {
    return err;
  }
  if (typeof err === 'object' && err !== null) {
    const rec = err as Record<string, unknown>;
    let baseMessage: string;
    if (typeof rec.message === 'string' && rec.message.length > 0) {
      baseMessage = rec.message;
    } else {
      try {
        baseMessage = JSON.stringify(rec);
      } catch {
        baseMessage = String(err);
      }
    }
    const metaParts: string[] = [];
    if (typeof rec.queue === 'string' && rec.queue.length > 0 && !baseMessage.includes(rec.queue)) {
      metaParts.push(`queue=${rec.queue}`);
    }
    if (
      typeof rec.worker === 'string' &&
      rec.worker.length > 0 &&
      !baseMessage.includes(rec.worker)
    ) {
      metaParts.push(`worker=${rec.worker}`);
    }
    const message = metaParts.length > 0 ? `${baseMessage} (${metaParts.join(', ')})` : baseMessage;
    const normalized = new Error(message);
    if (typeof rec.stack === 'string' && rec.stack.length > 0) {
      normalized.stack = rec.stack;
    }
    if (typeof rec.name === 'string' && rec.name.length > 0) {
      normalized.name = rec.name;
    }
    return normalized;
  }
  return new Error(String(err));
}

function collectErrors(target: Error[], err: unknown): void {
  if (err instanceof AggregateError) {
    for (const inner of err.errors) {
      target.push(toError(inner));
    }
    return;
  }
  target.push(toError(err));
}

function throwCollectedErrors(errors: Error[]): void {
  if (errors.length === 1) {
    throw errors[0];
  }
  if (errors.length > 1) {
    throw new AggregateError(errors, errors.map((e) => e.message).join('; '));
  }
}

function getClientStream(client: PoolClient): TrackableStream | undefined {
  return (client as unknown as { connection?: { stream?: TrackableStream } }).connection?.stream;
}

function ensureClientErrorGuard(client: PoolClient): void {
  if (errorGuardedClients.has(client)) {
    return;
  }
  errorGuardedClients.add(client);
  client.on('error', () => {
    // Expected when tearing down dead/stalled sockets during test cleanup.
  });
}

function ensureStreamErrorGuard(stream: TrackableStream): void {
  if (errorGuardedStreams.has(stream)) {
    return;
  }
  errorGuardedStreams.add(stream);
  stream.on?.('error', () => {
    // Expected when destroying dead/stalled sockets during test teardown.
  });
}

function destroyStream(stream: TrackableStream, err: Error): void {
  ensureStreamErrorGuard(stream);
  try {
    if (!stream.destroyed) {
      stream.destroy?.(err);
    }
  } catch {
    // Best-effort socket teardown.
  }
}

interface PoolAbortTracker {
  isDeliberateAbort: () => boolean;
  recordDeliberateError: (err: Error) => void;
  isExpectedPoolError: (err: unknown) => boolean;
  unexpectedPoolErrors: Error[];
}

function createPoolAbortTracker(defaultReasons: string[]): PoolAbortTracker {
  let deliberateAbort = false;
  const deliberateObjects = new WeakSet<object>();
  const expectedReasons = new Set<string>(defaultReasons);
  const unexpectedPoolErrors: Error[] = [];

  return {
    isDeliberateAbort: () => deliberateAbort,
    recordDeliberateError: (err: Error) => {
      deliberateAbort = true;
      deliberateObjects.add(err);
      expectedReasons.add(err.message);
    },
    isExpectedPoolError: (err: unknown) => {
      if (typeof err === 'object' && err !== null && deliberateObjects.has(err)) {
        return true;
      }
      if (!deliberateAbort) {
        return false;
      }
      return isExactCancellationMessage(toError(err).message, expectedReasons);
    },
    unexpectedPoolErrors,
  };
}

function attachPoolSocketTracker(
  pool: Pool,
  abortController: AbortController,
  isClosed: () => boolean
): {
  trackStream: (stream: TrackableStream | undefined) => void;
  trackClientStream: (client: PoolClient) => void;
  destroyAllSockets: (err: Error) => void;
  waitForAllStreamsClosed: () => Promise<void>;
} {
  const trackedClients = new Set<PoolClient>();
  const openStreams = new Set<TrackableStream>();
  const openStreamPromises = new Set<Promise<void>>();
  const streamPromises = new WeakMap<TrackableStream, Promise<void>>();

  const trackStream = (stream: TrackableStream | undefined): void => {
    if (!stream || stream.closed === true) {
      return;
    }
    ensureStreamErrorGuard(stream);
    if (streamPromises.has(stream)) {
      return;
    }
    openStreams.add(stream);
    const closePromise = new Promise<void>((resolve) => {
      if (stream.closed === true || typeof stream.once !== 'function') {
        openStreams.delete(stream);
        resolve();
        return;
      }
      stream.once('close', () => {
        openStreams.delete(stream);
        openStreamPromises.delete(closePromise);
        resolve();
      });
    });
    streamPromises.set(stream, closePromise);
    openStreamPromises.add(closePromise);
  };

  const trackClientStream = (client: PoolClient): void => {
    ensureClientErrorGuard(client);
    trackedClients.add(client);
    trackStream(getClientStream(client));
  };

  const onConnectOrAcquire = (client: PoolClient) => {
    trackClientStream(client);
    if (isClosed() || abortController.signal.aborted) {
      const stream = getClientStream(client);
      if (stream) {
        destroyStream(
          stream,
          toError(abortController.signal.reason ?? new Error('test database closed during connect'))
        );
      }
    }
  };

  pool.on('connect', onConnectOrAcquire);
  pool.on('acquire', onConnectOrAcquire);
  pool.on('remove', (client) => {
    trackStream(getClientStream(client));
    trackedClients.delete(client);
  });

  const destroyAllSockets = (err: Error): void => {
    const internalClients = (pool as unknown as { _clients?: PoolClient[] })._clients ?? [];
    for (const client of new Set<PoolClient>([...trackedClients, ...internalClients])) {
      trackClientStream(client);
      const stream = getClientStream(client);
      if (stream) {
        destroyStream(stream, err);
      }
    }
    for (const stream of [...openStreams]) {
      destroyStream(stream, err);
    }
  };

  const waitForAllStreamsClosed = async (): Promise<void> => {
    while (openStreamPromises.size > 0) {
      await Promise.all([...openStreamPromises]);
    }
  };

  return { trackStream, trackClientStream, destroyAllSockets, waitForAllStreamsClosed };
}

async function runBoundedPromise(
  promise: Promise<unknown>,
  deadlineMs: number
): Promise<'ok' | 'timeout'> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const outcome = await Promise.race([
      promise.then(() => 'ok' as const),
      new Promise<'timeout'>((resolve) => {
        timer = setTimeout(() => resolve('timeout'), deadlineMs);
      }),
    ]);
    if (outcome === 'timeout') {
      void promise.catch(() => {});
      return 'timeout';
    }
    return outcome;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function buildPool(
  connectionString: string,
  options: CancellablePoolOptions,
  abortTracker: PoolAbortTracker,
  onStreamCreated: (stream: TrackableStream) => void
): Pool {
  const statementTimeoutMs = options.statementTimeoutMs ?? 5_000;
  const queryTimeoutMs = options.queryTimeoutMs ?? 5_000;
  const connectionTimeoutMs = options.connectionTimeoutMs ?? 3_000;
  const max = options.max ?? 4;
  const userStreamFactory = options.stream;
  const config: PoolConfig = {
    connectionString,
    options: `-c statement_timeout=${statementTimeoutMs}`,
    query_timeout: queryTimeoutMs,
    connectionTimeoutMillis: connectionTimeoutMs,
    max,
    stream: () => {
      const created = userStreamFactory ? userStreamFactory() : new net.Socket();
      if (created) {
        onStreamCreated(created as unknown as TrackableStream);
      }
      return created;
    },
  };
  const pool = new Pool(config);
  pool.on('error', (err) => {
    if (!abortTracker.isExpectedPoolError(err)) {
      abortTracker.unexpectedPoolErrors.push(toError(err));
    }
  });
  return pool;
}

export function createCancellablePgBossDb(
  connectionString: string,
  options: CancellablePoolOptions = {}
): CancellablePgBossDb {
  const dbCloseDeadlineMs = options.dbCloseDeadlineMs ?? DEFAULT_DB_CLOSE_DEADLINE_MS;
  const abortController = new AbortController();
  const abortTracker = createPoolAbortTracker([
    'pg-boss test database closed',
    'pg-boss test database aborted',
  ]);
  const activeClients = new Map<PoolClient, () => void>();
  const pendingCancels = new Set<(err: Error) => void>();
  let closed = false;
  let closePromise: Promise<void> | null = null;
  let trackerRef: ReturnType<typeof attachPoolSocketTracker> | null = null;

  const pool = buildPool(connectionString, options, abortTracker, (stream) => {
    trackerRef?.trackStream(stream);
    if (closed || abortController.signal.aborted) {
      const abortErr = toError(
        abortController.signal.reason ?? new Error('pg-boss test database closed')
      );
      destroyStream(stream, abortErr);
    }
  });
  const tracker = attachPoolSocketTracker(pool, abortController, () => closed);
  trackerRef = tracker;

  const abortActiveQueries = (reason?: Error): void => {
    const abortError = reason ?? new Error('pg-boss test database aborted');
    abortTracker.recordDeliberateError(abortError);
    closed = true;
    if (!abortController.signal.aborted) {
      abortController.abort(abortError);
    }
    for (const rejectQuery of [...pendingCancels]) {
      pendingCancels.delete(rejectQuery);
      rejectQuery(abortError);
    }
    tracker.destroyAllSockets(abortError);
    for (const [client, releaseDestroyed] of [...activeClients.entries()]) {
      activeClients.delete(client);
      const stream = getClientStream(client);
      if (stream) {
        destroyStream(stream, abortError);
      }
      releaseDestroyed();
    }
  };

  const executeSql = async (text: string, values?: unknown[]): Promise<{ rows: any[] }> => {
    if (closed || abortController.signal.aborted) {
      throw toError(abortController.signal.reason ?? new Error('pg-boss test database is closed'));
    }

    const client = await new Promise<PoolClient>((resolve, reject) => {
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        reject(
          toError(abortController.signal.reason ?? new Error('pg-boss test database aborted'))
        );
      };
      abortController.signal.addEventListener('abort', onAbort, { once: true });

      pool.connect().then(
        (connected) => {
          abortController.signal.removeEventListener('abort', onAbort);
          tracker.trackClientStream(connected);
          if (settled || closed || abortController.signal.aborted) {
            const abortErr = toError(
              abortController.signal.reason ?? new Error('pg-boss test database aborted')
            );
            const stream = getClientStream(connected);
            if (stream) {
              destroyStream(stream, abortErr);
            }
            try {
              connected.release(true);
            } catch {
              // Ignore release error on late-aborted client.
            }
            if (!settled) {
              settled = true;
              reject(abortErr);
            }
            return;
          }
          settled = true;
          resolve(connected);
        },
        (err) => {
          abortController.signal.removeEventListener('abort', onAbort);
          if (!settled) {
            settled = true;
            reject(err);
          }
        }
      );
    });

    let released = false;
    let queryError: Error | null = null;
    const onClientError = (err: Error) => {
      queryError = err;
    };
    const releaseClient = (destroy: boolean): void => {
      if (released) return;
      released = true;
      client.removeListener('error', onClientError);
      activeClients.delete(client);
      const shouldDestroy =
        destroy || queryError !== null || closed || abortController.signal.aborted;
      if (shouldDestroy) {
        const stream = getClientStream(client);
        if (stream) {
          destroyStream(
            stream,
            queryError ?? toError(abortController.signal.reason ?? new Error('client destroyed'))
          );
        }
      }
      try {
        client.release(shouldDestroy);
      } catch {
        // Ignore double-release/destroyed-client errors during teardown.
      }
    };

    tracker.trackClientStream(client);
    client.on('error', onClientError);
    activeClients.set(client, () => releaseClient(true));

    try {
      const result = await new Promise<{ rows: any[] }>((resolve, reject) => {
        let settled = false;
        const cancelReject = (err: Error) => {
          if (settled) return;
          settled = true;
          reject(err);
        };
        pendingCancels.add(cancelReject);

        if (closed || abortController.signal.aborted) {
          pendingCancels.delete(cancelReject);
          cancelReject(
            toError(abortController.signal.reason ?? new Error('pg-boss test database aborted'))
          );
          return;
        }

        const queryPromise =
          values === undefined ? client.query(text) : client.query(text, values);
        queryPromise.then(
          (res) => {
            pendingCancels.delete(cancelReject);
            if (!settled) {
              settled = true;
              resolve({ rows: res.rows });
            }
          },
          (err) => {
            pendingCancels.delete(cancelReject);
            if (!settled) {
              settled = true;
              reject(err);
            }
          }
        );
      });
      releaseClient(false);
      return result;
    } catch (err) {
      releaseClient(true);
      throw err;
    }
  };

  const close = (deadlineMs = dbCloseDeadlineMs): Promise<void> => {
    if (closePromise) {
      return closePromise;
    }
    const closeErr = new Error('pg-boss test database closed');
    abortActiveQueries(closeErr);
    closePromise = (async () => {
      const errors: Error[] = [];
      try {
        const endAllPromise = Promise.all([
          Promise.resolve().then(() => pool.end()),
          tracker.waitForAllStreamsClosed(),
        ]);
        const outcome = await runBoundedPromise(endAllPromise, deadlineMs);
        if (outcome === 'timeout') {
          const timeoutErr = new Error(
            `pg-boss test database close() timed out after ${deadlineMs}ms`
          );
          abortTracker.recordDeliberateError(timeoutErr);
          tracker.destroyAllSockets(timeoutErr);
          errors.push(timeoutErr);
        }
      } catch (err) {
        collectErrors(errors, err);
      }
      throwCollectedErrors([...abortTracker.unexpectedPoolErrors, ...errors]);
    })();
    return closePromise;
  };

  return {
    executeSql,
    abortActiveQueries,
    close,
  };
}

export function createCancellableOltpTestDb(
  connectionString: string,
  options: CancellablePoolOptions = {}
): CancellableOltpTestDb {
  const dbCloseDeadlineMs = options.dbCloseDeadlineMs ?? DEFAULT_DB_CLOSE_DEADLINE_MS;
  const abortController = new AbortController();
  const abortTracker = createPoolAbortTracker([
    'oltp test database closed',
    'oltp test database aborted',
  ]);
  let closed = false;
  let closePromise: Promise<void> | null = null;
  let trackerRef: ReturnType<typeof attachPoolSocketTracker> | null = null;

  const pool = buildPool(connectionString, options, abortTracker, (stream) => {
    trackerRef?.trackStream(stream);
    if (closed || abortController.signal.aborted) {
      const abortErr = toError(
        abortController.signal.reason ?? new Error('oltp test database closed')
      );
      destroyStream(stream, abortErr);
    }
  });
  const db = new Kysely<OltpDatabase>({
    dialect: new PostgresDialect({ pool }),
  });
  const tracker = attachPoolSocketTracker(pool, abortController, () => closed);
  trackerRef = tracker;

  const abortActiveConnections = (reason?: Error): void => {
    const abortError = reason ?? new Error('oltp test database aborted');
    abortTracker.recordDeliberateError(abortError);
    closed = true;
    if (!abortController.signal.aborted) {
      abortController.abort(abortError);
    }
    tracker.destroyAllSockets(abortError);
  };

  const close = (deadlineMs = dbCloseDeadlineMs): Promise<void> => {
    if (closePromise) {
      return closePromise;
    }
    abortActiveConnections(new Error('oltp test database closed'));
    closePromise = (async () => {
      const errors: Error[] = [];
      try {
        const endAllPromise = Promise.all([
          Promise.resolve().then(() => db.destroy()),
          tracker.waitForAllStreamsClosed(),
        ]);
        const outcome = await runBoundedPromise(endAllPromise, deadlineMs);
        if (outcome === 'timeout') {
          const timeoutErr = new Error(
            `oltp test database close() timed out after ${deadlineMs}ms`
          );
          abortTracker.recordDeliberateError(timeoutErr);
          tracker.destroyAllSockets(timeoutErr);
          errors.push(timeoutErr);
        }
      } catch (err) {
        collectErrors(errors, err);
      }
      throwCollectedErrors([...abortTracker.unexpectedPoolErrors, ...errors]);
    })();
    return closePromise;
  };

  return {
    db,
    abortActiveConnections,
    close,
  };
}

const DEFAULT_ABORT_REASON_FRAGMENTS = [
  'pg-boss test database closed',
  'pg-boss test database aborted',
  'oltp test database closed',
  'oltp test database aborted',
];

export function registerBossCleanup(
  ctx: { onTestFinished: (fn: () => Promise<void>) => void },
  boss: BossLifecycleTarget,
  options: RegisterBossCleanupOptions = {}
): () => Promise<void> {
  const {
    worker,
    bossDb,
    appDb,
    workerStopDeadlineMs = DEFAULT_WORKER_STOP_DEADLINE_MS,
    bossStopDeadlineMs = DEFAULT_BOSS_STOP_DEADLINE_MS,
    dbCloseDeadlineMs = DEFAULT_DB_CLOSE_DEADLINE_MS,
  } = options;

  let cleanupPromise: Promise<void> | null = null;
  let cleanupSettledInFinally = false;
  let deliberateAbort = false;
  const expectedAbortReasons = new Set<string>(DEFAULT_ABORT_REASON_FRAGMENTS);
  const unexpectedBossErrors: Error[] = [];

  const isExpectedCancellationError = (normalized: Error): boolean => {
    if (!deliberateAbort) {
      return false;
    }
    return isExactCancellationMessage(normalized.message, expectedAbortReasons);
  };

  const onBossError = (err: unknown): void => {
    const normalized = toError(err);
    if (!isExpectedCancellationError(normalized)) {
      unexpectedBossErrors.push(normalized);
    }
  };
  boss.on?.('error', onBossError);

  const abortBothDbs = (err: Error): void => {
    deliberateAbort = true;
    expectedAbortReasons.add(err.message);
    bossDb?.abortActiveQueries(err);
    appDb?.abortActiveConnections(err);
  };

  const runCleanup = (): Promise<void> => {
    if (cleanupPromise) {
      return cleanupPromise;
    }
    cleanupPromise = (async () => {
      const errors: Error[] = [];
      let workerTimedOut = false;

      if (worker) {
        const workerStopPromise = Promise.resolve().then(() => worker.stop());
        let workerTimer: ReturnType<typeof setTimeout> | undefined;
        try {
          const outcome = await Promise.race([
            workerStopPromise.then(
              () => 'stopped' as const,
              (err) => {
                collectErrors(errors, err);
                return 'errored' as const;
              }
            ),
            new Promise<'timeout'>((resolve) => {
              workerTimer = setTimeout(() => resolve('timeout'), workerStopDeadlineMs);
            }),
          ]);
          if (outcome === 'timeout') {
            workerTimedOut = true;
            void workerStopPromise.catch(() => {});
            const timeoutErr = new Error(
              `OutboxWorker.stop() timed out after ${workerStopDeadlineMs}ms`
            );
            errors.push(timeoutErr);
            abortBothDbs(new Error(timeoutErr.message));
          }
        } finally {
          if (workerTimer !== undefined) {
            clearTimeout(workerTimer);
          }
        }
      }

      const bossStopPromise = Promise.resolve().then(() =>
        boss.stop(
          workerTimedOut ? { graceful: false } : { graceful: true, timeout: bossStopDeadlineMs }
        )
      );
      let bossTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        const bossOutcome = await Promise.race([
          bossStopPromise.then(
            () => 'stopped' as const,
            (err) => {
              collectErrors(errors, err);
              return 'errored' as const;
            }
          ),
          new Promise<'timeout'>((resolve) => {
            bossTimer = setTimeout(() => resolve('timeout'), bossStopDeadlineMs);
          }),
        ]);
        if (bossOutcome === 'timeout') {
          void bossStopPromise.catch(() => {});
          const bossTimeoutErr = new Error(`PgBoss.stop() timed out after ${bossStopDeadlineMs}ms`);
          abortBothDbs(new Error(bossTimeoutErr.message));
          await runBoundedPromise(bossStopPromise.catch(() => {}), BOSS_SETTLE_AFTER_ABORT_MS);
          errors.push(bossTimeoutErr);
        }
      } finally {
        if (bossTimer !== undefined) {
          clearTimeout(bossTimer);
        }
      }

      if (bossDb) {
        deliberateAbort = true;
        try {
          await bossDb.close(dbCloseDeadlineMs);
        } catch (err) {
          collectErrors(errors, err);
        }
      }

      if (appDb) {
        deliberateAbort = true;
        try {
          await appDb.close(dbCloseDeadlineMs);
        } catch (err) {
          collectErrors(errors, err);
        }
      }

      throwCollectedErrors([...unexpectedBossErrors, ...errors]);
    })();
    return cleanupPromise;
  };

  ctx.onTestFinished(async () => {
    if (cleanupSettledInFinally) {
      return;
    }
    await runCleanup();
  });

  return async () => {
    try {
      await runCleanup();
    } finally {
      cleanupSettledInFinally = true;
    }
  };
}
