import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  scanNoTxIo,
  scanNoTxIoSource,
} from '../../scripts/lib/no-tx-io-guard.mjs';
import {
  isInsideDbTransaction,
  StorageIoInsideTransactionError,
  withTenantTransaction,
} from '../../src/db/connection.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, '../../src');

describe('C-07a no-tx-io AST guard', () => {
  it('passes against live apps/api-oltp/src with zero findings and zero allowlist entries (Issue #44 PR 2/2)', () => {
    const result = scanNoTxIo(SRC_DIR);
    expect(result.violations).toEqual([]);
    expect(result.staleAllowlist).toEqual([]);
    expect(result.malformedAllowlist).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.totalAllowlistedExpected).toBe(0);
    expect(result.totalFindings).toBe(0);
  });

  it('flags object-store and external calls inside withTenantTransaction callbacks', () => {
    const sample = `
      export async function bad(db: Kysely<any>, store: any) {
        return withTenantTransaction(db, 't1', async (tx) => {
          await store.putObject('k', new Uint8Array());
          await store.getChunk('c');
          await fetch('https://example.invalid');
          return tx;
        });
      }
    `;
    const findings = scanNoTxIoSource('repositories/sample.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual(['putObject', 'getChunk', 'fetch']);
  });

  it('flags forbidden I/O inside functions taking a Kysely Transaction parameter', () => {
    const sample = `
      import type { Transaction } from 'kysely';
      export async function badHelper(tx: Transaction<any>, store: any, inspector: any) {
        await store.putChunk('s', 0, new Uint8Array());
        await inspector.inspect({});
        return tx;
      }
    `;
    const findings = scanNoTxIoSource('repositories/helper.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual(['putChunk', 'inspect']);
  });

  it('flags calls inside db.transaction().execute() callbacks', () => {
    const sample = `
      export async function badExec(db: any, publisher: any) {
        return db.transaction().setIsolationLevel('repeatable read').execute(async (tx: any) => {
          await publisher.issueViewerToken({});
          return tx;
        });
      }
    `;
    const findings = scanNoTxIoSource('repositories/exec.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual(['issueViewerToken']);
  });

  it('allows storage I/O strictly outside transactions', () => {
    const sample = `
      export async function good(db: Kysely<any>, store: any) {
        const pre = await withTenantTransaction(db, 't1', async (tx) => {
          return tx.selectFrom('files').select('id').executeTakeFirst();
        });
        await store.putObject('k', new Uint8Array());
        await store.deleteObject('k');
        return pre;
      }
    `;
    const findings = scanNoTxIoSource('repositories/good.ts', sample, []);
    expect(findings).toEqual([]);
  });

  it('detects named callbacks, bracket element access, and saved transaction builder variables (P2-06)', () => {
    const sample = `
      async function namedCb(tx: any, store: any) {
        await store.putObject('named', new Uint8Array());
        return tx;
      }
      export async function indirect(db: any, store: any) {
        await withTenantTransaction(db, 't1', namedCb);
        await withTenantTransaction(db, 't1', async (tx) => {
          await store['deleteObject']('bracket');
          await store[\`getChunk\`]('tpl');
          await globalThis['fetch']('https://example.invalid');
          return tx;
        });
        const txBuilder = db.transaction().setIsolationLevel('serializable');
        await txBuilder.execute(async (tx: any) => {
          await store.putChunk('s', 0, new Uint8Array());
          return tx;
        });
      }
    `;
    const findings = scanNoTxIoSource('repositories/indirect.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual([
      'putObject',
      'deleteObject',
      'getChunk',
      'fetch',
      'putChunk',
    ]);
  });

  it('rejects same-count call replacement when allowlist signature does not match (P2-06)', () => {
    const fsSample = `
      import type { Transaction } from 'kysely';
      export async function downloadSyncChunk(tx: Transaction<any>, store: any) {
        return store.getObjectSlice(evilKey, 0, 1);
      }
    `;
    const findings = scanNoTxIoSource('repositories/sync-repository.ts', fsSample, []);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.signature).toBe('store.getObjectSlice(evilKey, 0, 1)');
    expect(findings[0]?.signature).not.toBe(
      'store.getObjectSlice(objRow.object_key, 0, totalSizeBytes)'
    );
  });

  it('tracks ALS transaction lifecycle accurately across nested, parallel, and post-exit deferred work (P3-01)', async () => {
    const fakeDb = {
      transaction() {
        return {
          setIsolationLevel() {
            return this;
          },
          async execute<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
            return fn({
              async executeQuery() {
                return { rows: [] };
              },
            });
          },
        };
      },
    } as unknown as Parameters<typeof withTenantTransaction>[0];

    expect(isInsideDbTransaction()).toBe(false);

    let captureDeferred!: () => void;
    const deferredReady = new Promise<void>((res) => {
      captureDeferred = res;
    });
    let deferredState: boolean | null = null;
    let deferredTask!: Promise<void>;

    await withTenantTransaction(fakeDb, 'tenant-a', async () => {
      expect(isInsideDbTransaction()).toBe(true);
      deferredTask = deferredReady.then(() => {
        deferredState = isInsideDbTransaction();
      });
      await withTenantTransaction(fakeDb, 'tenant-a', async () => {
        expect(isInsideDbTransaction()).toBe(true);
      });
      // Outer transaction is still active after inner completes.
      expect(isInsideDbTransaction()).toBe(true);
    });

    expect(isInsideDbTransaction()).toBe(false);
    // Deferred continuation created inside TX must see false once TX has exited.
    captureDeferred();
    await deferredTask;
    expect(deferredState).toBe(false);

    // Parallel sibling outside TX must stay false while another branch is inside TX.
    let insideSaw = false;
    let siblingSaw = true;
    let releaseInside!: () => void;
    const insideGate = new Promise<void>((res) => {
      releaseInside = res;
    });
    const insidePromise = withTenantTransaction(fakeDb, 'tenant-b', async () => {
      insideSaw = isInsideDbTransaction();
      await insideGate;
    });
    const siblingPromise = Promise.resolve().then(() => {
      siblingSaw = isInsideDbTransaction();
    });
    await siblingPromise;
    releaseInside();
    await insidePromise;
    expect(insideSaw).toBe(true);
    expect(siblingSaw).toBe(false);
    expect(new StorageIoInsideTransactionError('test').code).toBe('STORAGE_IO_INSIDE_TRANSACTION');
  });

  it('detects reassigned tx builders, object-method callbacks, same-line duplicate calls, and scanNoTxIo violations (R2-P2-04)', async () => {
    const sample = `
      const ops = {
        async run(tx: any, store: any) {
          await store.putObject('obj-method', new Uint8Array());
          return tx;
        },
      };
      export async function indirectR2(db: any, store: any) {
        let txBuilder: any;
        txBuilder = db.transaction();
        await txBuilder.execute(async (tx: any) => {
          await store.getChunk('k'); await store.getChunk('k');
          return tx;
        });
        await withTenantTransaction(db, 't1', ops.run);
      }
    `;
    const findings = scanNoTxIoSource('repositories/r2.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual(['getChunk', 'getChunk', 'putObject']);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-notxio-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'sync-sample.ts'),
        `
          import type { Transaction } from 'kysely';
          export async function downloadSyncChunk(tx: Transaction<any>, store: any) {
            return store.getObjectSlice(evilKey, 0, 1);
          }
        `,
        'utf8'
      );
      const scan = scanNoTxIo(tmpDir, [
        {
          relPath: 'sync-sample.ts',
          scope: 'downloadSyncChunk',
          method: 'getObjectSlice',
          signature: 'store.getObjectSlice(objRow.object_key, 0, totalSizeBytes)',
          expectedCount: 1,
          targetIssue: '#44 PR 2/2',
        },
      ]);
      expect(scan.ok).toBe(false);
      expect(scan.violations).toHaveLength(1);
      expect(scan.staleAllowlist).toHaveLength(1);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('keeps ALS active across Kysely COMMIT and ROLLBACK settlement (R2-P2-05)', async () => {
    const createSettledTxDb = (mode: 'commit' | 'rollback') => {
      let releaseSettle!: () => void;
      const settleGate = new Promise<void>((res) => {
        releaseSettle = res;
      });
      let notifySettling!: () => void;
      const settling = new Promise<void>((res) => {
        notifySettling = res;
      });
      const db = {
        transaction() {
          return {
            setIsolationLevel() {
              return this;
            },
            async execute<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
              try {
                const res = await fn({
                  async executeQuery() {
                    return { rows: [] };
                  },
                });
                if (mode === 'commit') {
                  notifySettling();
                  await settleGate;
                }
                return res;
              } catch (err) {
                if (mode === 'rollback') {
                  notifySettling();
                  await settleGate;
                }
                throw err;
              }
            },
          };
        },
      } as unknown as Parameters<typeof withTenantTransaction>[0];
      return { db, settling, releaseSettle };
    };

    for (const mode of ['commit', 'rollback'] as const) {
      const { db, settling, releaseSettle } = createSettledTxDb(mode);
      let deferredState: boolean | null = null;
      let deferredRun!: Promise<void>;
      let triggerDeferred!: () => void;
      const deferredGate = new Promise<void>((res) => {
        triggerDeferred = res;
      });

      const txPromise = withTenantTransaction(db, 'tenant-settle', async () => {
        deferredRun = deferredGate.then(() => {
          deferredState = isInsideDbTransaction();
        });
        if (mode === 'rollback') {
          throw new Error('force rollback');
        }
      });

      await settling;
      // While COMMIT or ROLLBACK is still in flight, deferred work MUST still observe true.
      triggerDeferred();
      await deferredRun;
      expect(deferredState).toBe(true);
      expect(isInsideDbTransaction()).toBe(false);

      releaseSettle();
      if (mode === 'rollback') {
        await expect(txPromise).rejects.toThrow('force rollback');
      } else {
        await txPromise;
      }
      expect(isInsideDbTransaction()).toBe(false);
    }
  });

  it('detects same-file helper calls, assigned callbacks, and object shorthand callbacks inside TX (R3-P2-04)', async () => {
    const sample = `
      const readHelper = (store: any, key: string) => store.getObjectSlice(key, 0, 1);
      async function runShorthand(tx: any, store: any) {
        await store.putObject('short', new Uint8Array());
        return tx;
      }
      const ops = { runShorthand };
      let assignedCb: any;
      assignedCb = async (tx: any, store: any) => {
        await store.deleteObject('assigned');
        return tx;
      };
      export async function indirectR3(db: any, store: any, key: string) {
        await withTenantTransaction(db, 't1', async () => readHelper(store, key));
        await withTenantTransaction(db, 't1', ops.runShorthand);
        await withTenantTransaction(db, 't1', assignedCb);
      }
    `;
    const findings = scanNoTxIoSource('repositories/r3.ts', sample, []);
    expect(findings.map((f) => f.method)).toEqual([
      'getObjectSlice',
      'putObject',
      'deleteObject',
    ]);

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-notxio-r3-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'helper-bypass.ts'),
        `
          const read = (store: any, key: string) => store.getObjectSlice(key, 0, 1);
          export async function run(db: any, store: any, key: string) {
            return withTenantTransaction(db, 't1', async () => read(store, key));
          }
        `,
        'utf8'
      );
      const scan = scanNoTxIo(tmpDir, []);
      expect(scan.ok).toBe(false);
      expect(scan.violations).toHaveLength(1);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('resolves identifier alias callbacks across variable init, assignment, and object properties (R4-P2-03)', () => {
    const sample1 = `
      const read = async () => store.getObjectSlice(key, 0, 1);
      let cb: any;
      cb = read;
      await db.transaction().execute(cb);
    `;
    expect(scanNoTxIoSource('repositories/alias1.ts', sample1, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample2 = `
      const read = async () => store.getObjectSlice(key, 0, 1);
      const cb = read;
      await db.transaction().execute(cb);
    `;
    expect(scanNoTxIoSource('repositories/alias2.ts', sample2, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample3 = `
      const read = async () => store.getObjectSlice(key, 0, 1);
      const ops = { run: read };
      await db.transaction().execute(ops.run);
    `;
    expect(scanNoTxIoSource('repositories/alias3.ts', sample3, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);
  });

  it('resolves destructuring aliases, object-alias member propagation, and destructured forbidden methods (R5-P2-03)', () => {
    const sample1 = `
      const read = async () => store.getObjectSlice(key, 0, 1);
      const ops = { run: read };
      const { run: cb } = ops;
      await db.transaction().execute(cb);
    `;
    expect(scanNoTxIoSource('repositories/r5a.ts', sample1, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample2 = `
      const read = async () => store.getObjectSlice(key, 0, 1);
      const ops = { run: read };
      const another = ops;
      await db.transaction().execute(another.run);
    `;
    expect(scanNoTxIoSource('repositories/r5b.ts', sample2, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample3 = `
      const { getObjectSlice } = store;
      await withTenantTransaction(db, 't1', async () => getObjectSlice(key, 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r5c.ts', sample3, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);
  });

  it('tracks direct forbidden method aliases, compound member aliases, and terminates on shadowed cycles (R6-P2-04 / R6-P3-01)', () => {
    const sample1 = `
      const read = store.getObjectSlice;
      await withTenantTransaction(db, 't1', async () => read(key, 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r6a.ts', sample1, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample2 = `
      const { getObjectSlice: read } = store;
      const ops = { run: read };
      const another = ops;
      await withTenantTransaction(db, 't1', async () => another.run(key, 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r6b.ts', sample2, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const shadowedCycle = `
      const ops = { run() {} };
      const box = { ops };
      function f() {
        const ops = box;
        return ops;
      }
      export async function ok(db: any) {
        return withTenantTransaction(db, 't1', async () => f());
      }
    `;
    expect(scanNoTxIoSource('repositories/r6cycle.ts', shadowedCycle, [])).toEqual([]);
  });

  it('detects .bind(), .call(), and multi-level static member aliases inside TX (R7-P2-02)', () => {
    const sample1 = `
      const read = store.getObjectSlice.bind(store);
      await withTenantTransaction(db, 't', async () => read('k', 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r7bind.ts', sample1, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample2 = `
      const read = store.getObjectSlice;
      await withTenantTransaction(db, 't', async () => read.call(store, 'k', 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r7call.ts', sample2, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);

    const sample3 = `
      const read = store.getObjectSlice;
      const ops = { run: read };
      const box = { ops };
      await withTenantTransaction(db, 't', async () => box.ops.run('k', 0, 1));
    `;
    expect(scanNoTxIoSource('repositories/r7deep.ts', sample3, []).map((f) => f.method)).toEqual([
      'getObjectSlice',
    ]);
  });

  it('detects inline .bind() calls, nested object literal bindings, and bare forbidden function .bind() (R8-P2-02)', () => {
    const sample1 = `
      await withTenantTransaction(db, 't', async () =>
        store.getObjectSlice.bind(store)('k', 0, 1)
      );
    `;
    expect(
      scanNoTxIoSource('repositories/r8inlinebind.ts', sample1, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample2 = `
      const box = {
        ops: { run: store.getObjectSlice.bind(store) },
      };
      await withTenantTransaction(db, 't', async () =>
        box.ops.run('k', 0, 1)
      );
    `;
    expect(
      scanNoTxIoSource('repositories/r8nestedobj.ts', sample2, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample3 = `
      const read = fetch.bind(globalThis);
      await withTenantTransaction(db, 't', async () =>
        read(url)
      );
    `;
    expect(
      scanNoTxIoSource('repositories/r8fn.ts', sample3, []).map((f) => f.method)
    ).toEqual(['fetch']);
  });

  it('detects direct bound forbidden callbacks, property post-assignment, and withTenantTransaction aliases (R9-P2-01 / R9-P2-02)', () => {
    const sample1 = `
      withTenantTransaction(
        db,
        t,
        store.getObjectSlice.bind(store, 'k', 0, 1, undefined)
      );
    `;
    expect(
      scanNoTxIoSource('repositories/r9cb1.ts', sample1, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample2 = `
      const read = store.getObjectSlice.bind(store, 'k', 0, 1, undefined);
      db.transaction().execute(read);
    `;
    expect(
      scanNoTxIoSource('repositories/r9cb2.ts', sample2, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample3 = `
      const ops = {} as { read: any };
      ops.read = store.getObjectSlice.bind(store, 'k', 0, 1, undefined);
      withTenantTransaction(db, t, async () => ops.read());
    `;
    expect(
      scanNoTxIoSource('repositories/r9propassign.ts', sample3, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample4 = `
      const runTx = withTenantTransaction;
      runTx(db, t, async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r9txalias.ts', sample4, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);
  });

  it('detects namespace TX wrapper aliases, partial application (.bind/.call), satisfies, and conditional callbacks (R10-P2-01..03)', () => {
    const sample1 = `
      import * as conn from './db/connection.js';
      const runTx = conn.withTenantTransaction;
      runTx(db, t, async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r10ns1.ts', sample1, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample2 = `
      import * as conn from './db/connection.js';
      const { withTenantTransaction: runTx } = conn;
      runTx(db, t, async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r10ns2.ts', sample2, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample3 = `
      const runTx = withTenantTransaction.bind(undefined, db, t);
      runTx(async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r10bind1.ts', sample3, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample4 = `
      withTenantTransaction.bind(undefined, db)(t, async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r10bind2.ts', sample4, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample5 = `
      withTenantTransaction.call(undefined, db, t, async () => store.getObjectSlice('k', 0, 1));
    `;
    expect(
      scanNoTxIoSource('repositories/r10call.ts', sample5, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample6 = `
      withTenantTransaction(
        db,
        t,
        store.getObjectSlice.bind(store, 'k', 0, 1, undefined) satisfies () => Promise<unknown>
      );
    `;
    expect(
      scanNoTxIoSource('repositories/r10satisfies.ts', sample6, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);

    const sample7 = `
      const read = store.getObjectSlice.bind(store, 'k', 0, 1, undefined);
      db.transaction().execute(t ? read : async () => null);
    `;
    expect(
      scanNoTxIoSource('repositories/r10ternary.ts', sample7, []).map((f) => f.method)
    ).toEqual(['getObjectSlice']);
  });
});
