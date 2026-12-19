import { CompiledQuery, Kysely, PostgresDialect, type Transaction } from 'kysely';
import { Pool, type PoolConfig } from 'pg';
import type { SendOptions } from 'pg-boss';
import type { OltpDatabase } from './types.js';

export type BossDbAdapter = NonNullable<SendOptions['db']>;

export interface OltpDbHandle {
  db: Kysely<OltpDatabase>;
  pool: Pool;
  close: () => Promise<void>;
}

export class MissingTenantContextError extends Error {
  readonly code = 'MISSING_TENANT_CONTEXT';
  readonly status = 400;

  constructor(message = 'Non-empty tenantId is required for database execution') {
    super(message);
    this.name = 'MissingTenantContextError';
  }
}

export function createOltpDb(
  connectionString: string,
  options?: Omit<PoolConfig, 'connectionString'>
): OltpDbHandle {
  const pool = new Pool({
    connectionString,
    max: options?.max ?? 20,
    idleTimeoutMillis: options?.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options?.connectionTimeoutMillis ?? 5_000,
    ...options,
  });

  const db = new Kysely<OltpDatabase>({
    dialect: new PostgresDialect({ pool }),
  });

  return {
    db,
    pool,
    close: async () => {
      await db.destroy();
    },
  };
}

/**
 * Execute `fn` inside a PostgreSQL transaction pinned to a single `tenant_id`
 * via transaction-local `set_config('app.tenant_id', $1, true)` (`SET LOCAL`).
 *
 * Pool connection reuse never leaks tenant state because `is_local = true`
 * resets `app.tenant_id` automatically on COMMIT or ROLLBACK.
 */
export async function withTenantTransaction<T>(
  db: Kysely<OltpDatabase>,
  tenantId: string,
  fn: (tx: Transaction<OltpDatabase>) => Promise<T>,
  options?: {
    isolationLevel?: 'read committed' | 'repeatable read' | 'serializable';
  }
): Promise<T> {
  if (typeof tenantId !== 'string' || tenantId.trim().length === 0) {
    throw new MissingTenantContextError();
  }
  const normalizedTenantId = tenantId.trim();
  const builder = options?.isolationLevel
    ? db.transaction().setIsolationLevel(options.isolationLevel)
    : db.transaction();
  return builder.execute(async (tx) => {
    await tx.executeQuery(
      CompiledQuery.raw("SELECT set_config('app.tenant_id', $1, true)", [
        normalizedTenantId,
      ])
    );
    return fn(tx);
  });
}

/**
 * Adapt a Kysely `Transaction` into `pg-boss`'s `IDatabase` so `boss.send(..., { db })`
 * shares the exact PostgreSQL transaction boundary as business data & outbox writes.
 */
export function kyselyTxAsBossDb(tx: Transaction<OltpDatabase>): BossDbAdapter {
  return {
    async executeSql(text: string, values?: unknown[]) {
      const res = await tx.executeQuery<Record<string, unknown>>(
        CompiledQuery.raw(text, values ? [...values] : [])
      );
      return { rows: res.rows };
    },
  };
}
