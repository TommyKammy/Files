import { Kysely, PostgresDialect, type PostgresPool } from 'kysely';
import {
  Migrator,
  type Migration,
  type MigrationProvider,
} from 'kysely/migration';
import { Pool, type PoolClient } from 'pg';
import { getConstructionPlans, PgBoss } from 'pg-boss';
import { OLTP_CAS_GC_QUEUE } from '../domain/cas.js';
import { OLTP_AI_CLASSIFY_QUEUE } from '../domain/folder-ai-policy.js';
import { OLTP_RETENTION_PURGE_QUEUE } from '../domain/version-retention.js';
import { OLTP_OUTBOX_QUEUE } from '../outbox/outbox-service.js';
import * as migration0001 from './migrations/0001_oltp_core_and_rls.js';
import * as migration0002 from './migrations/0002_timeline_projections.js';
import * as migration0003 from './migrations/0003_governance_and_accesskit.js';
import * as migration0004 from './migrations/0004_audit_observability.js';
import * as migration0005 from './migrations/0005_files_notes.js';
import * as migration0006 from './migrations/0006_draflow_governance_workflows.js';
import * as migration0007 from './migrations/0007_data_plane_delivery.js';
import * as migration0008 from './migrations/0008_sync_engine.js';
import * as migration0009 from './migrations/0009_ai_governance.js';
import * as migration0010 from './migrations/0010_oidc_scim_sessions.js';
import * as migration0011 from './migrations/0011_scale_indexes.js';
import * as migration0012 from './migrations/0012_trgm_search_definer.js';
import * as migration0013 from './migrations/0013_scim_user_name_fields.js';
import * as migration0014 from './migrations/0014_tenant_scoped_cas.js';
import * as migration0015 from './migrations/0015_tenant_storage_stats.js';
import * as migration0016 from './migrations/0016_api_tokens.js';
import * as migration0017 from './migrations/0017_upload_operations.js';
import * as migration0018 from './migrations/0018_folder_ai_policies.js';
import * as migration0019 from './migrations/0019_version_retention_restore.js';
import * as migration0020 from './migrations/0020_concurrency_versions.js';
import * as migration0021 from './migrations/0021_external_share_expiry.js';

const MIGRATION_ADVISORY_LOCK_KEY = 2026121701;

class StaticMigrationProvider implements MigrationProvider {
  async getMigrations(): Promise<Record<string, Migration>> {
    return {
      '0001_oltp_core_and_rls': migration0001,
      '0002_timeline_projections': migration0002,
      '0003_governance_and_accesskit': migration0003,
      '0004_audit_observability': migration0004,
      '0005_files_notes': migration0005,
      '0006_draflow_governance_workflows': migration0006,
      '0007_data_plane_delivery': migration0007,
      '0008_sync_engine': migration0008,
      '0009_ai_governance': migration0009,
      '0010_oidc_scim_sessions': migration0010,
      '0011_scale_indexes': migration0011,
      '0012_trgm_search_definer': migration0012,
      '0013_scim_user_name_fields': migration0013,
      '0014_tenant_scoped_cas': migration0014,
      '0015_tenant_storage_stats': migration0015,
      '0016_api_tokens': migration0016,
      '0017_upload_operations': migration0017,
      '0018_folder_ai_policies': migration0018,
      '0019_version_retention_restore': migration0019,
      '0020_concurrency_versions': migration0020,
      '0021_external_share_expiry': migration0021,
    };
  }
}

function quoteIdent(ident: string): string {
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(ident)) {
    throw new Error(`Invalid SQL identifier: ${ident}`);
  }
  return `"${ident}"`;
}

function quoteLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Run application Kysely migrations and install the `pg-boss` schema under the
 * migrator/admin role, serialized by a PostgreSQL advisory lock.
 */
export async function runOltpMigrations(
  adminPool: Pool,
  options?: { installPgBoss?: boolean; pgBossSchema?: string }
): Promise<{ appliedMigrations: string[] }> {
  const client = await adminPool.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_ADVISORY_LOCK_KEY]);

    // Serialize all migration and pg-boss queries over the single reserved client
    // so callers passing a bounded `max: 1` pool never deadlock waiting on a 2nd slot.
    let queryTail: Promise<unknown> = Promise.resolve();
    const runOnReservedClient = <R extends Record<string, unknown> = Record<string, unknown>>(
      text: string,
      values?: ReadonlyArray<unknown>
    ) => {
      const exec = queryTail.then(() =>
        values ? client.query<R>(text, [...values]) : client.query<R>(text)
      );
      queryTail = exec.catch(() => {});
      return exec;
    };

    const singleClientPool: PostgresPool = {
      options: {},
      async connect() {
        return {
          query: ((sqlText: string, params?: ReadonlyArray<unknown>) =>
            runOnReservedClient(sqlText, params)) as unknown as PoolClient['query'],
          release: () => {},
        };
      },
      async end() {},
    };

    const adminDb = new Kysely<unknown>({
      dialect: new PostgresDialect({ pool: singleClientPool }),
    });

    const migrator = new Migrator({
      db: adminDb,
      provider: new StaticMigrationProvider(),
    });

    const { error, results } = await migrator.migrateToLatest();
    if (error) {
      throw error;
    }

    if (options?.installPgBoss !== false) {
      const schema = options?.pgBossSchema ?? 'pgboss';
      const existsRes = await runOnReservedClient<{ reg: string | null }>(
        'SELECT to_regclass($1)::text AS reg',
        [`${schema}.job`]
      );
      if (!existsRes.rows[0]?.reg) {
        const ddl = getConstructionPlans(schema);
        await runOnReservedClient(ddl);
      }

      // Ensure the outbox dispatch queue exists before runtime roles start.
      const bossAdmin = new PgBoss({
        db: {
          async executeSql(text, values) {
            const res = await runOnReservedClient(text, values);
            if (Array.isArray(res)) {
              return { rows: res.flatMap((r) => r.rows ?? []) };
            }
            return { rows: res.rows ?? [] };
          },
        },
        schema,
        migrate: true,
        createSchema: false,
        supervise: false,
      });
      const bossErrors: Error[] = [];
      bossAdmin.on('error', (err) => {
        bossErrors.push(err);
      });
      await bossAdmin.start();
      try {
        await bossAdmin.createQueue(OLTP_OUTBOX_QUEUE, {
          retryLimit: 3,
          retryDelay: 1,
          expireInSeconds: 60,
        });
        await bossAdmin.createQueue(OLTP_CAS_GC_QUEUE, {
          policy: 'stately',
          retryLimit: 3,
          retryDelay: 5,
          expireInSeconds: 120,
        });
        await bossAdmin.createQueue(OLTP_AI_CLASSIFY_QUEUE, {
          retryLimit: 3,
          retryDelay: 2,
          expireInSeconds: 120,
        });
        await bossAdmin.createQueue(OLTP_RETENTION_PURGE_QUEUE, {
          policy: 'stately',
          retryLimit: 3,
          retryDelay: 5,
          expireInSeconds: 180,
        });
      } finally {
        await bossAdmin.stop({ graceful: true, timeout: 5_000 });
      }
      if (bossErrors.length > 0) {
        throw bossErrors[0];
      }
    }

    return {
      appliedMigrations: (results ?? [])
        .filter((r) => r.status === 'Success')
        .map((r) => r.migrationName),
    };
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_ADVISORY_LOCK_KEY]).catch(() => {});
    client.release();
  }
}

/**
 * Create or update a least-privilege non-superuser, NOBYPASSRLS runtime role
 * separated from the schema owner/migrator role (`DAT-02` / `AC-21`).
 */
export async function provisionAppRuntimeRole(
  adminPool: Pool,
  input: {
    roleName: string;
    password: string;
    pgBossSchema?: string;
  }
): Promise<void> {
  const roleIdent = quoteIdent(input.roleName);
  const pgBossSchema = quoteIdent(input.pgBossSchema ?? 'pgboss');
  const pwdLiteral = quoteLiteral(input.password);

  await adminPool.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = ${quoteLiteral(input.roleName)}) THEN
        EXECUTE 'CREATE ROLE ' || ${quoteLiteral(roleIdent)} || ' LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD ' || ${quoteLiteral(pwdLiteral)};
      ELSE
        EXECUTE 'ALTER ROLE ' || ${quoteLiteral(roleIdent)} || ' WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD ' || ${quoteLiteral(pwdLiteral)};
      END IF;
    END
    $$;
  `);

  await adminPool.query(`REVOKE ALL ON SCHEMA public FROM ${roleIdent}`);
  await adminPool.query(`GRANT USAGE ON SCHEMA public TO ${roleIdent}`);
  await adminPool.query(
    `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${roleIdent}`
  );
  await adminPool.query(
    `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${roleIdent}`
  );
  // Keep migration history owned and readable only by migrator.
  await adminPool.query(
    `REVOKE ALL ON TABLE public.kysely_migration, public.kysely_migration_lock FROM ${roleIdent}`
  );
  // Provision a minimal NOLOGIN BYPASSRLS owner exclusively for the aggregate-only
  // `get_outbox_sink_backlog_summary()` function so cross-tenant sink gauges still work
  // under `FORCE ROW LEVEL SECURITY` even if table migrations ran under a non-BYPASSRLS role.
  const backlogOwnerIdent = quoteIdent('files_outbox_backlog_owner');
  await adminPool.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_outbox_backlog_owner') THEN
        EXECUTE 'CREATE ROLE ${backlogOwnerIdent.replace(/'/g, "''")} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      ELSE
        EXECUTE 'ALTER ROLE ${backlogOwnerIdent.replace(/'/g, "''")} WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      END IF;
      IF to_regclass('public.outbox_events') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON TABLE public.outbox_events TO ${backlogOwnerIdent.replace(/'/g, "''")}';
      END IF;
      IF to_regprocedure('public.get_outbox_sink_backlog_summary()') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.get_outbox_sink_backlog_summary() OWNER TO ${backlogOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.get_outbox_sink_backlog_summary() TO ' || ${quoteLiteral(roleIdent)};
      END IF;
    END
    $$;
  `);

  // Provision a minimal NOLOGIN BYPASSRLS owner exclusively for the pre-tenant exact-match
  // auth/SCIM lookup functions so session & SCIM resolution work under `FORCE ROW LEVEL SECURITY`
  // without trusting client-supplied `X-Tenant-Id` headers.
  const authLookupOwnerIdent = quoteIdent('files_auth_lookup_owner');
  await adminPool.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_auth_lookup_owner') THEN
        EXECUTE 'CREATE ROLE ${authLookupOwnerIdent.replace(/'/g, "''")} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      ELSE
        EXECUTE 'ALTER ROLE ${authLookupOwnerIdent.replace(/'/g, "''")} WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      END IF;
      IF to_regclass('public.sessions') IS NOT NULL
         AND to_regclass('public.scim_tokens') IS NOT NULL
         AND to_regclass('public.tenants') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON TABLE public.sessions, public.scim_tokens, public.tenants TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
      END IF;
      IF to_regprocedure('public.lookup_session_tenant_by_token_hash(text)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.lookup_session_tenant_by_token_hash(TEXT) OWNER TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.lookup_session_tenant_by_token_hash(TEXT) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
      IF to_regprocedure('public.lookup_scim_token_by_hash(text)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.lookup_scim_token_by_hash(TEXT) OWNER TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.lookup_scim_token_by_hash(TEXT) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
      IF to_regprocedure('public.lookup_tenant_exists(text)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.lookup_tenant_exists(TEXT) OWNER TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.lookup_tenant_exists(TEXT) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
      IF to_regclass('public.api_tokens') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON TABLE public.api_tokens TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
      END IF;
      IF to_regprocedure('public.lookup_api_token_by_hash(text)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.lookup_api_token_by_hash(TEXT) OWNER TO ${authLookupOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.lookup_api_token_by_hash(TEXT) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
    END
    $$;
  `);

  // Provision a minimal NOLOGIN BYPASSRLS owner exclusively for the tenant-pinned
  // `search_tenant_*_ids_trgm` candidate-ID functions so `ILIKE` substring search can
  // leverage composite `(tenant_id, name gin_trgm_ops)` GIN indexes under `FORCE RLS`
  // while exposing only column-level `SELECT` and zero cross-tenant visibility.
  const searchIndexOwnerIdent = quoteIdent('files_search_index_owner');
  await adminPool.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_search_index_owner') THEN
        EXECUTE 'CREATE ROLE ${searchIndexOwnerIdent.replace(/'/g, "''")} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      ELSE
        EXECUTE 'ALTER ROLE ${searchIndexOwnerIdent.replace(/'/g, "''")} WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS NOREPLICATION';
      END IF;
      IF to_regclass('public.files') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT (id, tenant_id, name, deleted_at, upload_state) ON TABLE public.files TO ${searchIndexOwnerIdent.replace(/'/g, "''")}';
      END IF;
      IF to_regclass('public.folders') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT (id, tenant_id, name, deleted_at) ON TABLE public.folders TO ${searchIndexOwnerIdent.replace(/'/g, "''")}';
      END IF;
      IF to_regprocedure('public.search_tenant_file_ids_trgm(text,integer)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.search_tenant_file_ids_trgm(TEXT, INTEGER) OWNER TO ${searchIndexOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.search_tenant_file_ids_trgm(TEXT, INTEGER) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
      IF to_regprocedure('public.search_tenant_folder_ids_trgm(text,integer)') IS NOT NULL THEN
        EXECUTE 'ALTER FUNCTION public.search_tenant_folder_ids_trgm(TEXT, INTEGER) OWNER TO ${searchIndexOwnerIdent.replace(/'/g, "''")}';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.search_tenant_folder_ids_trgm(TEXT, INTEGER) TO ' || ${quoteLiteral(roleIdent)};
      END IF;
    END
    $$;
  `);

  const schemaExists = await adminPool.query<{ exists: boolean }>(
    'SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1) AS exists',
    [input.pgBossSchema ?? 'pgboss']
  );
  if (schemaExists.rows[0]?.exists) {
    await adminPool.query(`GRANT USAGE ON SCHEMA ${pgBossSchema} TO ${roleIdent}`);
    await adminPool.query(
      `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${pgBossSchema} TO ${roleIdent}`
    );
    await adminPool.query(
      `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${pgBossSchema} TO ${roleIdent}`
    );
    await adminPool.query(
      `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ${pgBossSchema} TO ${roleIdent}`
    );
  }
}
