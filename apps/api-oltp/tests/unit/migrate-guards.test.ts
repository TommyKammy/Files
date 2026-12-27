import { describe, expect, it, vi, beforeEach } from 'vitest';

const migrateState = {
  error: undefined as unknown,
  results: [] as Array<{ status: string; migrationName: string }>,
  bossErrorToEmit: null as Error | null,
};

vi.mock('kysely/migration', () => ({
  Migrator: class MockMigrator {
    async migrateToLatest() {
      return { error: migrateState.error, results: migrateState.results };
    }
  },
}));

vi.mock('pg-boss', () => ({
  getConstructionPlans: () => 'SELECT 1',
  PgBoss: class MockPgBoss {
    private handlers: Array<(err: Error) => void> = [];
    on(event: string, cb: (err: Error) => void) {
      if (event === 'error') this.handlers.push(cb);
    }
    async start() {
      if (migrateState.bossErrorToEmit) {
        for (const h of this.handlers) h(migrateState.bossErrorToEmit);
      }
    }
    async createQueue() {}
    async stop() {}
  },
}));

import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import type { Pool } from 'pg';

function makeMockPool(): Pool {
  const client = {
    query: vi.fn(async (text: string) => {
      if (text.includes('to_regclass')) {
        return { rows: [{ reg: 'pgboss.job' }] };
      }
      return { rows: [] };
    }),
    release: vi.fn(),
  };
  return {
    connect: vi.fn(async () => client),
    query: vi.fn(async () => ({ rows: [] })),
  } as unknown as Pool;
}

describe('db/migrate.ts fail-closed guards (Issue #51 / C-12d)', () => {
  beforeEach(() => {
    migrateState.error = undefined;
    migrateState.results = [];
    migrateState.bossErrorToEmit = null;
  });

  it('rejects unsafe SQL role identifiers in provisionAppRuntimeRole', async () => {
    const pool = makeMockPool();
    await expect(
      provisionAppRuntimeRole(pool, { roleName: 'bad; DROP TABLE users;--', password: 'pw' })
    ).rejects.toThrow(/Invalid SQL identifier/);
    expect(pool.query).not.toHaveBeenCalled();
  });

  it('rethrows migration errors returned by Kysely Migrator', async () => {
    const pool = makeMockPool();
    migrateState.error = new Error('migration_0001_failed');
    await expect(runOltpMigrations(pool, { installPgBoss: false })).rejects.toThrow(
      'migration_0001_failed'
    );
  });

  it('propagates pg-boss errors emitted during queue provisioning', async () => {
    const pool = makeMockPool();
    migrateState.bossErrorToEmit = new Error('pgboss_queue_init_failed');
    await expect(runOltpMigrations(pool, { installPgBoss: true })).rejects.toThrow(
      'pgboss_queue_init_failed'
    );
  });
});
