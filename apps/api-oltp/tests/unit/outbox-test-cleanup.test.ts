import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import { Duplex } from 'node:stream';
import type { Kysely } from 'kysely';
import { PgBoss } from 'pg-boss';
import { describe, expect, it, vi } from 'vitest';
import { withTenantTransaction } from '../../src/db/connection.js';
import type { OltpDatabase } from '../../src/db/types.js';
import {
  claimOutboxEvent,
  failOutboxEvent,
  OLTP_OUTBOX_QUEUE,
  redriveDeadLetterEvent,
} from '../../src/outbox/outbox-service.js';
import { OutboxWorker } from '../../src/outbox/outbox-worker.js';
import {
  createCancellableOltpTestDb,
  createCancellablePgBossDb,
  registerBossCleanup,
  type CancellablePgBossDb,
} from '../helpers/outbox-test-cleanup.js';

const require = createRequire(import.meta.url);
const pgbossPkg = require('pg-boss/package.json') as { pgboss: { schema: number } };
const PGBOSS_SCHEMA_VERSION = pgbossPkg.pgboss.schema;

function createSyntheticTestCtx() {
  const finishedHooks: Array<() => Promise<void>> = [];
  return {
    ctx: {
      onTestFinished: (fn: () => Promise<void>) => {
        finishedHooks.push(fn);
      },
    },
    runOnTestFinished: async () => {
      for (const fn of [...finishedHooks].reverse()) {
        await fn();
      }
    },
  };
}

function makePgPacket(typeChar: string, payload: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header.write(typeChar, 0, 1, 'ascii');
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

function pgAuthOkAndReady(): Buffer {
  const authOkPayload = Buffer.alloc(4);
  authOkPayload.writeInt32BE(0, 0);
  return Buffer.concat([makePgPacket('R', authOkPayload), makePgPacket('Z', Buffer.from('I'))]);
}

function pgStartupErrorResponse(message = 'authentication failed'): Buffer {
  return makePgPacket('E', Buffer.from(`SFATAL\0C28P01\0M${message}\0\0`, 'utf8'));
}

function pgCommandCompleteAndReady(tag = 'SELECT 0'): Buffer {
  return Buffer.concat([
    makePgPacket('C', Buffer.from(`${tag}\0`, 'utf8')),
    makePgPacket('Z', Buffer.from('I')),
  ]);
}

interface SyntheticSocketHandle {
  socket: Duplex;
  releaseDestroy: () => void;
  waitClosed: () => Promise<void>;
}

function createSyntheticSocket(
  options: {
    hangDestroy?: boolean;
    pgHandshake?: boolean;
    failHandshake?: boolean;
    hangQueries?: boolean;
  } = {}
): SyntheticSocketHandle {
  let pendingDestroyCallback: ((err?: Error | null) => void) | null = null;
  let handshakeDone = false;
  let incoming = Buffer.alloc(0);

  const socket = new Duplex({
    read() {
      // Driven explicitly below.
    },
    write(chunk, _encoding, callback) {
      if (options.pgHandshake || options.failHandshake) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        incoming = Buffer.concat([incoming, buf]);
        if (!handshakeDone) {
          if (incoming.length >= 8) {
            const startupLen = incoming.readInt32BE(0);
            if (incoming.length >= startupLen) {
              incoming = incoming.subarray(startupLen);
              handshakeDone = true;
              queueMicrotask(() => {
                if (socket.destroyed) return;
                if (options.failHandshake) {
                  socket.push(pgStartupErrorResponse());
                } else {
                  socket.push(pgAuthOkAndReady());
                }
              });
            }
          }
        } else if (options.pgHandshake) {
          while (incoming.length >= 5) {
            const msgType = String.fromCharCode(incoming[0]!);
            const msgLen = incoming.readInt32BE(1);
            if (incoming.length < msgLen + 1) {
              break;
            }
            incoming = incoming.subarray(msgLen + 1);
            if (options.hangQueries) {
              continue;
            }
            if (msgType === 'Q') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(pgCommandCompleteAndReady());
                }
              });
            } else if (msgType === 'P') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(makePgPacket('1', Buffer.alloc(0)));
                }
              });
            } else if (msgType === 'B') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(makePgPacket('2', Buffer.alloc(0)));
                }
              });
            } else if (msgType === 'D') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(makePgPacket('n', Buffer.alloc(0)));
                }
              });
            } else if (msgType === 'E') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(makePgPacket('C', Buffer.from('SELECT 0\0', 'utf8')));
                }
              });
            } else if (msgType === 'S') {
              queueMicrotask(() => {
                if (!socket.destroyed) {
                  socket.push(makePgPacket('Z', Buffer.from('I')));
                }
              });
            }
          }
        }
      }
      callback();
    },
    destroy(err, callback) {
      if (options.hangDestroy) {
        pendingDestroyCallback = callback;
        return;
      }
      callback(err);
    },
  });

  // Capture actual 'close' event upfront so waitClosed() never returns early on socket.closed.
  const closeEventPromise = new Promise<void>((resolve) => {
    socket.once('close', () => resolve());
  });

  Object.assign(socket, {
    setNoDelay: () => socket,
    setKeepAlive: () => socket,
    ref: () => socket,
    unref: () => socket,
    connect: () => {
      queueMicrotask(() => {
        if (!socket.destroyed) {
          socket.emit('connect');
        }
      });
      return socket;
    },
  });

  const releaseDestroy = () => {
    const cb = pendingDestroyCallback;
    pendingDestroyCallback = null;
    cb?.(null);
  };

  return {
    socket,
    releaseDestroy,
    waitClosed: () => closeEventPromise,
  };
}

function createStallingPgBossDb(
  options: { failOnVersionQuery?: boolean; failFetchWith?: Error } = {}
) {
  const pendingCancels = new Set<(err: Error) => void>();
  let abortCalls = 0;
  let closeCalls = 0;
  let fetchStartedResolve: (() => void) | null = null;
  const fetchStarted = new Promise<void>((resolve) => {
    fetchStartedResolve = resolve;
  });

  const db: CancellablePgBossDb = {
    async executeSql(text: string): Promise<{ rows: any[] }> {
      const lower = text.toLowerCase();
      if (lower.includes('to_regclass')) {
        return { rows: [{ name: 'pgboss.version' }] };
      }
      if (lower.includes('from pgboss.version')) {
        if (options.failOnVersionQuery) {
          throw new Error('simulated version check failure during start');
        }
        return { rows: [{ version: PGBOSS_SCHEMA_VERSION }] };
      }
      if (lower.includes('current_database()')) {
        return { rows: [{ name: 'test_db' }] };
      }
      if (lower.includes('for update skip locked') || lower.includes('pgboss.job')) {
        fetchStartedResolve?.();
        fetchStartedResolve = null;
        return new Promise<{ rows: any[] }>((_, reject) => {
          const cancel = (err: Error) => {
            pendingCancels.delete(cancel);
            reject(err);
          };
          pendingCancels.add(cancel);
        });
      }
      if (lower.includes('from pgboss.queue')) {
        return {
          rows: [
            {
              name: OLTP_OUTBOX_QUEUE,
              policy: 'standard',
              retryLimit: 2,
              retryDelay: 0,
              retryBackoff: false,
              expireInSeconds: 900,
              retentionSeconds: 1209600,
              deleteAfterSeconds: 604800,
              partition: false,
              heartbeatSeconds: null,
              notify: false,
              paused: false,
              pausedOn: null,
              table: 'job',
              createdOn: new Date(),
              updatedOn: new Date(),
            },
          ],
        };
      }
      return { rows: [] };
    },
    abortActiveQueries(reason?: Error): void {
      abortCalls += 1;
      const err = reason ?? options.failFetchWith ?? new Error('aborted');
      for (const cancel of [...pendingCancels]) {
        cancel(err);
      }
    },
    async close(): Promise<void> {
      closeCalls += 1;
      db.abortActiveQueries(new Error('closed'));
    },
  };

  return {
    db,
    fetchStarted,
    getAbortCalls: () => abortCalls,
    getCloseCalls: () => closeCalls,
  };
}

describe('outbox-test-cleanup helpers (Round-2..Round-5 P2/P3 regressions)', () => {
  it('aborts a stalled pg-boss worker fetch during shutdown, completes within bound, and surfaces only the worker stop timeout', async () => {
    const { ctx, runOnTestFinished } = createSyntheticTestCtx();
    const synthetic = createStallingPgBossDb();
    const boss = new PgBoss({
      db: synthetic.db,
      migrate: false,
      createSchema: false,
      supervise: false,
      schedule: false,
      registerInstance: false,
    });
    const worker = new OutboxWorker({
      db: {} as Kysely<OltpDatabase>,
      boss,
      pollingIntervalSeconds: 0.5,
      sinks: {},
    });
    const cleanup = registerBossCleanup(ctx, boss, {
      worker,
      bossDb: synthetic.db,
      workerStopDeadlineMs: 80,
      bossStopDeadlineMs: 500,
    });

    try {
      await boss.start();
      await worker.start();
      let watchdog: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          synthetic.fetchStarted,
          new Promise<never>((_, reject) => {
            watchdog = setTimeout(() => reject(new Error('worker fetch did not start')), 2_000);
          }),
        ]);
      } finally {
        if (watchdog !== undefined) {
          clearTimeout(watchdog);
        }
      }

      const startMs = Date.now();
      let caught: unknown;
      try {
        await cleanup();
      } catch (err) {
        caught = err;
      }
      const elapsedMs = Date.now() - startMs;

      // Real PgBoss cancellation error must NOT leak into AggregateError.
      expect(caught).toBeInstanceOf(Error);
      expect(caught).not.toBeInstanceOf(AggregateError);
      expect((caught as Error).message).toBe('OutboxWorker.stop() timed out after 80ms');
      expect(elapsedMs).toBeLessThan(500);
      expect(synthetic.getAbortCalls()).toBeGreaterThanOrEqual(1);
      expect(synthetic.getCloseCalls()).toBe(1);

      await expect(runOnTestFinished()).resolves.toBeUndefined();
    } finally {
      await runOnTestFinished().catch(() => {});
    }
  });

  it('preserves multiple errors via AggregateError when worker stop times out and forced boss stop or db close fails', async () => {
    const { ctx } = createSyntheticTestCtx();
    const abortActiveQueries = vi.fn();
    const abortActiveConnections = vi.fn();
    const closeBossDb = vi.fn(async () => {
      throw new Error('boss db close boom');
    });
    const closeAppDb = vi.fn(async () => {
      throw new Error('app db close boom');
    });
    const boss = {
      stop: vi.fn(async () => {
        throw new Error('boss stop boom');
      }),
    };
    const worker = {
      stop: vi.fn(() => new Promise<void>(() => {})),
    };
    const cleanup = registerBossCleanup(ctx, boss, {
      worker,
      bossDb: { abortActiveQueries, close: closeBossDb },
      appDb: { abortActiveConnections, close: closeAppDb },
      workerStopDeadlineMs: 40,
      bossStopDeadlineMs: 200,
    });

    let caught: unknown;
    try {
      await cleanup();
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(AggregateError);
    const messages = (caught as AggregateError).errors.map((e) => (e as Error).message);
    expect(messages).toEqual([
      'OutboxWorker.stop() timed out after 40ms',
      'boss stop boom',
      'boss db close boom',
      'app db close boom',
    ]);
    expect(abortActiveQueries).toHaveBeenCalledTimes(1);
    expect(abortActiveConnections).toHaveBeenCalledTimes(1);
    expect(boss.stop).toHaveBeenCalledWith({ graceful: false });
    expect(closeBossDb).toHaveBeenCalledTimes(1);
    expect(closeAppDb).toHaveBeenCalledTimes(1);
  });

  it('runs boss.stop() and bossDb.close() when PgBoss.start() rejects inside try/finally', async () => {
    const { ctx, runOnTestFinished } = createSyntheticTestCtx();
    const synthetic = createStallingPgBossDb({ failOnVersionQuery: true });
    const boss = new PgBoss({
      db: synthetic.db,
      migrate: false,
      createSchema: false,
      supervise: false,
      schedule: false,
      registerInstance: false,
    });
    const stopSpy = vi.spyOn(boss, 'stop');
    const cleanup = registerBossCleanup(ctx, boss, {
      bossDb: synthetic.db,
      bossStopDeadlineMs: 500,
    });

    await expect(
      (async () => {
        try {
          await boss.start();
        } finally {
          await cleanup();
        }
      })()
    ).rejects.toThrow('simulated version check failure during start');

    expect(stopSpy).toHaveBeenCalledTimes(1);
    expect(synthetic.getCloseCalls()).toBe(1);
    await expect(runOnTestFinished()).resolves.toBeUndefined();
  });

  it('executes cleanup once when onTestFinished fires before finally (Vitest timeout path)', async () => {
    const { ctx, runOnTestFinished } = createSyntheticTestCtx();
    const abortActiveQueries = vi.fn();
    const close = vi.fn(async () => {});
    const boss = {
      stop: vi.fn(async () => {}),
    };
    const worker = {
      stop: vi.fn(async () => {}),
    };
    const cleanup = registerBossCleanup(ctx, boss, {
      worker,
      bossDb: { abortActiveQueries, close },
    });

    await runOnTestFinished();
    await cleanup();

    expect(worker.stop).toHaveBeenCalledTimes(1);
    expect(boss.stop).toHaveBeenCalledTimes(1);
    expect(boss.stop).toHaveBeenCalledWith({ graceful: true, timeout: 5_000 });
    expect(close).toHaveBeenCalledTimes(1);
  });

  it('destroys connecting dead sockets and reports close() timeout cleanly with releasable destroy stall', async () => {
    const normalHandle = createSyntheticSocket();
    const bossDb = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
      connectionTimeoutMs: 5_000,
      queryTimeoutMs: 5_000,
      dbCloseDeadlineMs: 250,
      stream: () => normalHandle.socket,
    });

    const queryPromise = bossDb.executeSql('SELECT 1');
    await Promise.resolve();
    const startMs = Date.now();
    bossDb.abortActiveQueries(new Error('forced abort'));
    await expect(queryPromise).rejects.toThrow('forced abort');
    await expect(bossDb.close(250)).resolves.toBeUndefined();
    await normalHandle.waitClosed();
    expect(normalHandle.socket.closed).toBe(true);
    expect(Date.now() - startMs).toBeLessThan(1_000);

    const hangingHandle = createSyntheticSocket({ hangDestroy: true });
    const hangingBossDb = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
      connectionTimeoutMs: 5_000,
      queryTimeoutMs: 5_000,
      dbCloseDeadlineMs: 80,
      stream: () => hangingHandle.socket,
    });
    const { ctx } = createSyntheticTestCtx();
    const cleanup = registerBossCleanup(
      ctx,
      { stop: vi.fn(async () => {}) },
      {
        worker: { stop: vi.fn(() => new Promise<void>(() => {})) },
        bossDb: hangingBossDb,
        workerStopDeadlineMs: 40,
        bossStopDeadlineMs: 200,
        dbCloseDeadlineMs: 80,
      }
    );

    try {
      const hangingQuery = hangingBossDb.executeSql('SELECT 1');
      const hangingQueryExpectation = expect(hangingQuery).rejects.toThrow();
      await new Promise((resolve) => setTimeout(resolve, 15));
      let caught: unknown;
      try {
        await cleanup();
      } catch (err) {
        caught = err;
      }
      await hangingQueryExpectation;
      expect(caught).toBeInstanceOf(AggregateError);
      const messages = (caught as AggregateError).errors.map((e) => (e as Error).message);
      expect(messages.some((m) => m.includes('OutboxWorker.stop() timed out after 40ms'))).toBe(
        true
      );
      expect(messages.some((m) => m.includes('pg-boss test database close() timed out'))).toBe(
        true
      );
    } finally {
      hangingHandle.releaseDestroy();
      await hangingHandle.waitClosed();
    }
  });

  it('tracks and closes sockets whose startup handshake fails (PgBoss and OLTP DBs)', async () => {
    for (const kind of ['pgboss', 'oltp'] as const) {
      // 1. Normal destroy completes and emits close.
      const normalHandle = createSyntheticSocket({ failHandshake: true });
      if (kind === 'pgboss') {
        const db = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 500,
          dbCloseDeadlineMs: 100,
          stream: () => normalHandle.socket,
        });
        await expect(db.executeSql('SELECT 1')).rejects.toThrow(/authentication failed/);
        await expect(db.close(100)).resolves.toBeUndefined();
      } else {
        const appDb = createCancellableOltpTestDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 500,
          dbCloseDeadlineMs: 100,
          stream: () => normalHandle.socket,
        });
        await expect(
          appDb.db.selectFrom('outbox_events').select('id').executeTakeFirst()
        ).rejects.toThrow(/authentication failed/);
        await expect(appDb.close(100)).resolves.toBeUndefined();
      }
      await normalHandle.waitClosed();
      expect(normalHandle.socket.closed).toBe(true);

      // 2. Hanging destroy rejects close() with timeout.
      const hangingHandle = createSyntheticSocket({ failHandshake: true, hangDestroy: true });
      try {
        if (kind === 'pgboss') {
          const db = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
            connectionTimeoutMs: 1_000,
            queryTimeoutMs: 500,
            dbCloseDeadlineMs: 60,
            stream: () => hangingHandle.socket,
          });
          await expect(db.executeSql('SELECT 1')).rejects.toThrow(/authentication failed/);
          await expect(db.close(60)).rejects.toThrow(
            /pg-boss test database close\(\) timed out after 60ms/
          );
        } else {
          const appDb = createCancellableOltpTestDb('postgres://user:pass@127.0.0.1:5432/testdb', {
            connectionTimeoutMs: 1_000,
            queryTimeoutMs: 500,
            dbCloseDeadlineMs: 60,
            stream: () => hangingHandle.socket,
          });
          await expect(
            appDb.db.selectFrom('outbox_events').select('id').executeTakeFirst()
          ).rejects.toThrow(/authentication failed/);
          await expect(appDb.close(60)).rejects.toThrow(
            /oltp test database close\(\) timed out after 60ms/
          );
        }
        expect(hangingHandle.socket.closed).toBe(false);
      } finally {
        hangingHandle.releaseDestroy();
        await hangingHandle.waitClosed();
      }
    }
  });

  it('rejects close() when established idle or active sockets fail to emit close (PgBoss and OLTP DBs)', async () => {
    const cases = [
      { kind: 'pgboss' as const, state: 'idle' as const },
      { kind: 'pgboss' as const, state: 'active' as const },
      { kind: 'oltp' as const, state: 'idle' as const },
      { kind: 'oltp' as const, state: 'active' as const },
    ];

    for (const tc of cases) {
      if (tc.kind === 'pgboss') {
        const handle = createSyntheticSocket({
          pgHandshake: true,
          hangDestroy: true,
          hangQueries: tc.state === 'active',
        });
        const db = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 250,
          dbCloseDeadlineMs: 60,
          stream: () => handle.socket,
        });
        try {
          if (tc.state === 'idle') {
            await db.executeSql('SELECT 1');
            await expect(db.close(60)).rejects.toThrow(
              /pg-boss test database close\(\) timed out after 60ms/
            );
            expect(handle.socket.closed).toBe(false);
          } else {
            const pendingQuery = db.executeSql('SELECT 1');
            const expectedReject = expect(pendingQuery).rejects.toThrow();
            await new Promise((resolve) => setTimeout(resolve, 20));
            await expect(db.close(60)).rejects.toThrow(
              /pg-boss test database close\(\) timed out after 60ms/
            );
            expect(handle.socket.closed).toBe(false);
            await expectedReject;
          }
        } finally {
          handle.releaseDestroy();
          await handle.waitClosed();
        }
      } else {
        const oltpHandle = createSyntheticSocket({
          pgHandshake: true,
          hangDestroy: true,
          hangQueries: tc.state === 'active',
        });
        const appDb = createCancellableOltpTestDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 250,
          dbCloseDeadlineMs: 60,
          stream: () => oltpHandle.socket,
        });
        let expectedTxReject: Promise<void> | null = null;
        try {
          if (tc.state === 'idle') {
            await appDb.db.selectFrom('outbox_events').select('id').executeTakeFirst();
            await expect(appDb.close(60)).rejects.toThrow(
              /oltp test database close\(\) timed out after 60ms/
            );
            expect(oltpHandle.socket.closed).toBe(false);
          } else {
            const txPromise = withTenantTransaction(appDb.db, 'tenant-active', async (tx) => {
              return tx.selectFrom('outbox_events').select('id').executeTakeFirst();
            });
            expectedTxReject = expect(txPromise).rejects.toThrow();
            await new Promise((resolve) => setTimeout(resolve, 20));
            await expect(appDb.close(60)).rejects.toThrow(
              /oltp test database close\(\) timed out after 60ms/
            );
            expect(oltpHandle.socket.closed).toBe(false);
          }
        } finally {
          oltpHandle.releaseDestroy();
          await oltpHandle.waitClosed();
          if (expectedTxReject) {
            await expectedTxReject;
          }
        }
      }
    }
  });

  it('destroys dead sockets in real createCancellableOltpTestDb during withTenantTransaction', async () => {
    const deadHandle = createSyntheticSocket();
    const appDb = createCancellableOltpTestDb('postgres://user:pass@127.0.0.1:5432/testdb', {
      connectionTimeoutMs: 5_000,
      queryTimeoutMs: 5_000,
      dbCloseDeadlineMs: 250,
      stream: () => deadHandle.socket,
    });

    const txPromise = withTenantTransaction(appDb.db, 'tenant-dead-socket', async (tx) => {
      return tx.selectFrom('outbox_events').select('id').executeTakeFirst();
    });
    const txExpectation = expect(txPromise).rejects.toThrow();
    await new Promise((resolve) => setTimeout(resolve, 15));

    const startMs = Date.now();
    appDb.abortActiveConnections(new Error('forced app db abort'));
    await txExpectation;
    await expect(appDb.close(250)).resolves.toBeUndefined();
    await deadHandle.waitClosed();
    expect(deadHandle.socket.closed).toBe(true);
    expect(Date.now() - startMs).toBeLessThan(1_000);
  });

  it('surfaces unexpected idle pool errors during graceful shutdown for both PgBoss and OLTP DBs', async () => {
    for (const kind of ['pgboss', 'oltp'] as const) {
      const handle = createSyntheticSocket({ pgHandshake: true });
      const { ctx } = createSyntheticTestCtx();
      if (kind === 'pgboss') {
        const db = createCancellablePgBossDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 500,
          dbCloseDeadlineMs: 200,
          stream: () => handle.socket,
        });
        await db.executeSql('SELECT 1');
        const cleanup = registerBossCleanup(
          ctx,
          {
            stop: vi.fn(async () => {
              handle.socket.destroy(new Error('unexpected idle connection failure'));
              await handle.waitClosed();
            }),
          },
          { bossDb: db }
        );
        await expect(cleanup()).rejects.toThrow('unexpected idle connection failure');
      } else {
        const appDb = createCancellableOltpTestDb('postgres://user:pass@127.0.0.1:5432/testdb', {
          connectionTimeoutMs: 1_000,
          queryTimeoutMs: 500,
          dbCloseDeadlineMs: 200,
          stream: () => handle.socket,
        });
        await appDb.db.selectFrom('outbox_events').select('id').executeTakeFirst();
        const cleanup = registerBossCleanup(
          ctx,
          {
            stop: vi.fn(async () => {
              handle.socket.destroy(new Error('unexpected idle connection failure'));
              await handle.waitClosed();
            }),
          },
          { appDb }
        );
        await expect(cleanup()).rejects.toThrow('unexpected idle connection failure');
      }
    }
  });

  it('propagates cleanup errors to onTestFinished when overlapping with in-flight finally, but suppresses duplicate failure sequentially', async () => {
    const { ctx, runOnTestFinished } = createSyntheticTestCtx();
    const cleanup = registerBossCleanup(
      ctx,
      { stop: vi.fn(async () => {}) },
      {
        worker: { stop: vi.fn(() => new Promise<void>(() => {})) },
        workerStopDeadlineMs: 60,
        bossStopDeadlineMs: 200,
      }
    );

    const finallyPromise = cleanup();
    const hookPromise = runOnTestFinished();

    await Promise.all([
      expect(finallyPromise).rejects.toThrow(/OutboxWorker\.stop\(\) timed out after 60ms/),
      expect(hookPromise).rejects.toThrow(/OutboxWorker\.stop\(\) timed out after 60ms/),
    ]);

    await expect(runOnTestFinished()).resolves.toBeUndefined();
  });

  it('surfaces unexpected PgBoss plain-object errors during graceful shutdown and matches cancellation reasons strictly', async () => {
    // 1. Unexpected plain-object error during graceful shutdown preserves exact message, stack, queue, worker.
    const suppliedStack = 'Error: worker fetch failed\n    at test';
    const { ctx: gracefulCtx } = createSyntheticTestCtx();
    const gracefulEmitter = new EventEmitter();
    const gracefulBoss = Object.assign(gracefulEmitter, {
      stop: vi.fn(async () => {
        gracefulEmitter.emit('error', {
          message: 'worker fetch failed',
          stack: suppliedStack,
          queue: OLTP_OUTBOX_QUEUE,
          worker: 'worker-123',
        });
      }),
    });
    const gracefulCleanup = registerBossCleanup(gracefulCtx, gracefulBoss);

    let gracefulCaught: unknown;
    try {
      await gracefulCleanup();
    } catch (err) {
      gracefulCaught = err;
    }
    expect(gracefulCaught).toBeInstanceOf(Error);
    expect(gracefulCaught).not.toBeInstanceOf(AggregateError);
    expect((gracefulCaught as Error).message).toBe(
      `worker fetch failed (queue=${OLTP_OUTBOX_QUEUE}, worker=worker-123)`
    );
    expect((gracefulCaught as Error).stack).toBe(suppliedStack);

    // 2. Unrelated or incomplete/extended cancellation suffixes during db.close() must NOT be suppressed.
    const unexpectedSuffixMessages = [
      'pg-boss test database closed too early',
      'pg-boss test database closed (queue=q)',
      'pg-boss test database closed (worker=w)',
      'pg-boss test database closed (queue=q, worker=w, cause=connection lost)',
    ];
    for (const unexpectedMessage of unexpectedSuffixMessages) {
      const { ctx: substringCtx } = createSyntheticTestCtx();
      const substringEmitter = new EventEmitter();
      const substringBossDb = {
        abortActiveQueries: vi.fn(),
        close: vi.fn(async () => {
          substringEmitter.emit('error', new Error(unexpectedMessage));
        }),
      };
      const substringBoss = Object.assign(substringEmitter, {
        stop: vi.fn(async () => {}),
      });
      const substringCleanup = registerBossCleanup(substringCtx, substringBoss, {
        bossDb: substringBossDb,
      });
      let substringCaught: unknown;
      try {
        await substringCleanup();
      } catch (err) {
        substringCaught = err;
      }
      expect(substringCaught).toBeInstanceOf(Error);
      expect(substringCaught).not.toBeInstanceOf(AggregateError);
      expect((substringCaught as Error).message).toBe(unexpectedMessage);
    }

    // 3. Exact deliberate abort cancellation error is suppressed, leaving only the worker timeout Error.
    const { ctx: abortCtx } = createSyntheticTestCtx();
    const abortEmitter = new EventEmitter();
    const bossDb = {
      abortActiveQueries: vi.fn(() => {
        abortEmitter.emit('error', {
          message: 'OutboxWorker.stop() timed out after 40ms',
          queue: OLTP_OUTBOX_QUEUE,
          worker: 'worker-456',
        });
      }),
      close: vi.fn(async () => {}),
    };
    const abortBoss = Object.assign(abortEmitter, {
      stop: vi.fn(async () => {}),
    });
    const abortCleanup = registerBossCleanup(abortCtx, abortBoss, {
      worker: { stop: vi.fn(() => new Promise<void>(() => {})) },
      bossDb,
      workerStopDeadlineMs: 40,
      bossStopDeadlineMs: 200,
    });

    let abortCaught: unknown;
    try {
      await abortCleanup();
    } catch (err) {
      abortCaught = err;
    }
    expect(abortCaught).toBeInstanceOf(Error);
    expect(abortCaught).not.toBeInstanceOf(AggregateError);
    expect((abortCaught as Error).message).toBe('OutboxWorker.stop() timed out after 40ms');
  });

  it('failOutboxEvent refuses update when row is missing or lease/status mismatches (outbox-service.ts:413)', async () => {
    const makeTx = (row: unknown) => ({
      selectFrom: () => ({
        select: () => ({
          where: function () { return this; },
          forUpdate: function () { return this; },
          executeTakeFirst: async () => row,
        }),
      }),
    });

    await expect(
      failOutboxEvent(makeTx(undefined) as never, {
        tenantId: 't1',
        eventId: 'e1',
        leaseToken: 'stale-lease',
        errorMessage: 'err',
      })
    ).resolves.toEqual({ applied: false, deadLettered: false });

    await expect(
      failOutboxEvent(
        makeTx({
          id: 'e1',
          attempts: 1,
          max_attempts: 3,
          status: 'processing',
          lease_token: 'other-lease',
        }) as never,
        {
          tenantId: 't1',
          eventId: 'e1',
          leaseToken: 'stale-lease',
          errorMessage: 'err',
        }
      )
    ).resolves.toEqual({ applied: false, deadLettered: false });
  });

  it('claimOutboxEvent returns null when no candidate row exists (outbox-service.ts:338) and redriveDeadLetterEvent returns false when no row updated (L493)', async () => {
    const emptyTx = {
      transformQuery: (node: unknown) => node,
      compileQuery: () => ({ sql: '', parameters: [], query: {} }),
      executeQuery: async () => ({ rows: [] }),
    };
    const fakeTx = {
      getExecutor: () => emptyTx,
      updateTable: () => ({
        set: function () { return this; },
        where: function () { return this; },
        returning: function () { return this; },
        executeTakeFirst: async () => undefined,
      }),
    };
    await expect(
      claimOutboxEvent(fakeTx as never, { tenantId: 't1' })
    ).resolves.toBeNull();

    await expect(
      redriveDeadLetterEvent(fakeTx as never, {
        tenantId: 't1',
        eventId: 'e-missing',
        actorId: 'u1',
      })
    ).resolves.toBe(false);
  });
});
