import { sql, type Kysely } from 'kysely';

const VERSION_RETENTION_TABLES = [
  'file_version_retentions',
  'purge_jobs',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE retention_policies
      ADD COLUMN IF NOT EXISTS policy_version BIGINT NOT NULL DEFAULT 1
        CHECK (policy_version >= 1)
  `.execute(db);

  await sql`
    ALTER TABLE file_objects
      ADD COLUMN IF NOT EXISTS restored_from_version_id TEXT NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS file_version_retentions (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      file_id TEXT NOT NULL,
      version_id TEXT NOT NULL,
      file_version BIGINT NOT NULL CHECK (file_version >= 1),
      policy_id TEXT NULL,
      policy_name TEXT NOT NULL CHECK (length(trim(policy_name)) BETWEEN 1 AND 255),
      policy_version BIGINT NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
      policy_source TEXT NOT NULL
        CHECK (policy_source IN ('folder_policy', 'classification_policy', 'explicit_backfill')),
      anchored_at TIMESTAMPTZ NOT NULL,
      retain_until TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CHECK (retain_until > anchored_at),
      PRIMARY KEY (tenant_id, file_id, version_id),
      FOREIGN KEY (tenant_id, file_id, version_id)
        REFERENCES file_objects (tenant_id, file_id, version_id)
        ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, policy_id)
        REFERENCES retention_policies (tenant_id, id)
        ON DELETE SET NULL (policy_id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_file_version_retentions_expiry
      ON file_version_retentions (tenant_id, retain_until, file_id)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_file_version_retentions_file_expiry
      ON file_version_retentions (tenant_id, file_id, retain_until DESC)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_file_version_retentions_policy
      ON file_version_retentions (tenant_id, policy_id)
      WHERE policy_id IS NOT NULL
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.prevent_version_retention_shortening()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    BEGIN
      IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION 'file_version_retentions.tenant_id is immutable';
      END IF;
      IF NEW.file_id IS DISTINCT FROM OLD.file_id THEN
        RAISE EXCEPTION 'file_version_retentions.file_id is immutable';
      END IF;
      IF NEW.version_id IS DISTINCT FROM OLD.version_id THEN
        RAISE EXCEPTION 'file_version_retentions.version_id is immutable';
      END IF;
      IF NEW.file_version IS DISTINCT FROM OLD.file_version THEN
        RAISE EXCEPTION 'file_version_retentions.file_version is immutable';
      END IF;
      IF NEW.anchored_at IS DISTINCT FROM OLD.anchored_at THEN
        RAISE EXCEPTION 'file_version_retentions.anchored_at is immutable';
      END IF;
      IF NEW.retain_until < OLD.retain_until THEN
        RAISE EXCEPTION 'file_version_retentions.retain_until cannot be shortened (old=%, new=%)',
          OLD.retain_until, NEW.retain_until;
      END IF;
      RETURN NEW;
    END;
    $$;
  `.execute(db);

  await sql`
    DROP TRIGGER IF EXISTS trg_prevent_version_retention_shortening ON file_version_retentions
  `.execute(db);
  await sql`
    CREATE TRIGGER trg_prevent_version_retention_shortening
      BEFORE UPDATE ON file_version_retentions
      FOR EACH ROW
      EXECUTE FUNCTION public.prevent_version_retention_shortening()
  `.execute(db);

  // Prevent direct DELETE of unexpired retention snapshots while the parent file_objects row
  // still exists (blocks DELETE+INSERT shortening bypass). Cascading DELETE from `file_objects`
  // or `files` passes because the parent row is already absent during AFTER-parent cascade.
  await sql`
    CREATE OR REPLACE FUNCTION public.prevent_direct_version_retention_delete()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    BEGIN
      IF EXISTS (
        SELECT 1
          FROM public.file_objects fo
         WHERE fo.tenant_id = OLD.tenant_id
           AND fo.file_id = OLD.file_id
           AND fo.version_id = OLD.version_id
      ) THEN
        RAISE EXCEPTION 'file_version_retentions rows cannot be directly deleted while parent version exists';
      END IF;
      RETURN OLD;
    END;
    $$;
  `.execute(db);

  await sql`
    DROP TRIGGER IF EXISTS trg_prevent_direct_version_retention_delete ON file_version_retentions
  `.execute(db);
  await sql`
    CREATE TRIGGER trg_prevent_direct_version_retention_delete
      BEFORE DELETE ON file_version_retentions
      FOR EACH ROW
      EXECUTE FUNCTION public.prevent_direct_version_retention_delete()
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS purge_jobs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      job_kind TEXT NOT NULL
        CHECK (job_kind IN ('folder_purge', 'bulk_purge', 'version_prune', 'scheduled_trash_purge')),
      status TEXT NOT NULL
        CHECK (status IN ('pending', 'running', 'completed', 'partial', 'failed')),
      dry_run BOOLEAN NOT NULL DEFAULT false,
      target_folder_id TEXT NULL,
      target_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
      processed_item_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
      total_count INTEGER NOT NULL DEFAULT 0 CHECK (total_count >= 0),
      purged_count INTEGER NOT NULL DEFAULT 0 CHECK (purged_count >= 0),
      skipped_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_count >= 0),
      rejected_count INTEGER NOT NULL DEFAULT 0 CHECK (rejected_count >= 0),
      cursor_index INTEGER NOT NULL DEFAULT 0 CHECK (cursor_index >= 0),
      result_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      requested_by TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      completed_at TIMESTAMPTZ NULL,
      UNIQUE (tenant_id, operation_id),
      FOREIGN KEY (tenant_id, requested_by)
        REFERENCES users (tenant_id, id)
        ON DELETE SET NULL (requested_by)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_purge_jobs_tenant_created
      ON purge_jobs (tenant_id, created_at DESC)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_purge_jobs_requested_by
      ON purge_jobs (tenant_id, requested_by)
      WHERE requested_by IS NOT NULL
  `.execute(db);

  for (const table of VERSION_RETENTION_TABLES) {
    await sql.raw(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`).execute(db);
    await sql.raw(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`).execute(db);
    await sql.raw(`DROP POLICY IF EXISTS tenant_isolation_${table} ON ${table}`).execute(db);
    await sql.raw(`
      CREATE POLICY tenant_isolation_${table} ON ${table}
        USING (
          NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
          AND tenant_id = current_setting('app.tenant_id', true)
        )
        WITH CHECK (
          NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
          AND tenant_id = current_setting('app.tenant_id', true)
        )
    `).execute(db);
  }
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TRIGGER IF EXISTS trg_prevent_direct_version_retention_delete ON file_version_retentions`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.prevent_direct_version_retention_delete()`.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_prevent_version_retention_shortening ON file_version_retentions`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.prevent_version_retention_shortening()`.execute(db);
  for (const table of [...VERSION_RETENTION_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
  await sql`ALTER TABLE file_objects DROP COLUMN IF EXISTS restored_from_version_id`.execute(db);
  await sql`ALTER TABLE retention_policies DROP COLUMN IF EXISTS policy_version`.execute(db);
}
