import { sql, type Kysely } from 'kysely';

const CAS_TABLES = [
  'storage_blobs',
  'storage_blob_deletions',
  'legal_holds',
  'retention_policies',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS storage_blobs (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      object_key TEXT NOT NULL CHECK (length(object_key) BETWEEN 1 AND 1024),
      ref_count BIGINT NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
      gc_eligible_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, sha256),
      UNIQUE (object_key)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_storage_blobs_gc_eligible
      ON storage_blobs (tenant_id, gc_eligible_at, sha256)
      WHERE ref_count = 0 AND gc_eligible_at IS NOT NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS storage_blob_deletions (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      store_kind TEXT NOT NULL DEFAULT 'sync'
        CHECK (store_kind IN ('sync', 'note_attachment')),
      sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
      object_key TEXT NOT NULL CHECK (length(object_key) BETWEEN 1 AND 1024),
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'deleted', 'failed', 'dead_letter')),
      attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
      lease_token TEXT,
      lease_expires_at TIMESTAMPTZ,
      last_error TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      deleted_at TIMESTAMPTZ,
      UNIQUE (object_key)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_storage_blob_deletions_pending
      ON storage_blob_deletions (tenant_id, status, created_at, id)
      WHERE status IN ('pending', 'processing', 'failed')
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS legal_holds (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 255),
      reason TEXT,
      target_type TEXT NOT NULL CHECK (target_type IN ('folder', 'file', 'user')),
      target_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'released')),
      created_by TEXT NOT NULL,
      released_by TEXT,
      released_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_legal_holds_target
      ON legal_holds (tenant_id, status, target_type, target_id)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS retention_policies (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 255),
      target_type TEXT NOT NULL CHECK (target_type IN ('folder', 'classification')),
      target_value TEXT NOT NULL CHECK (length(trim(target_value)) BETWEEN 1 AND 255),
      retention_days INTEGER NOT NULL CHECK (retention_days >= 1 AND retention_days <= 3650),
      enabled BOOLEAN NOT NULL DEFAULT true,
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_retention_policies_tenant_enabled
      ON retention_policies (tenant_id, enabled, target_type, target_value)
  `.execute(db);

  await sql`
    ALTER TABLE tenant_policies
      ADD COLUMN IF NOT EXISTS cas_gc_grace_seconds INTEGER NOT NULL DEFAULT 86400
        CHECK (cas_gc_grace_seconds >= 0 AND cas_gc_grace_seconds <= 2592000)
  `.execute(db);

  await sql`
    ALTER TABLE file_objects
      ADD COLUMN IF NOT EXISTS blob_sha256 TEXT
        CHECK (blob_sha256 IS NULL OR blob_sha256 ~ '^[0-9a-f]{64}$')
  `.execute(db);

  await sql`
    DO $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'fk_file_objects_storage_blob'
           AND conrelid = 'public.file_objects'::regclass
      ) THEN
        ALTER TABLE file_objects
          ADD CONSTRAINT fk_file_objects_storage_blob
          FOREIGN KEY (tenant_id, blob_sha256)
          REFERENCES storage_blobs (tenant_id, sha256)
          ON DELETE NO ACTION;
      END IF;
    END
    $$;
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_file_objects_tenant_blob_sha256
      ON file_objects (tenant_id, blob_sha256)
      WHERE blob_sha256 IS NOT NULL
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_file_objects_tenant_legacy_object_key
      ON file_objects (tenant_id, object_key)
      WHERE blob_sha256 IS NULL
  `.execute(db);

  // Preserve consumed daily AI budget ledger rows when a file is permanently purged
  // using PostgreSQL 15+ column-list `ON DELETE SET NULL (file_id)` (`tenant_id` stays intact).
  await sql`
    DO $$
    DECLARE
      fk_name TEXT;
    BEGIN
      FOR fk_name IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.ai_usage_ledger'::regclass
           AND confrelid = 'public.files'::regclass
           AND contype = 'f'
      LOOP
        EXECUTE format('ALTER TABLE public.ai_usage_ledger DROP CONSTRAINT %I', fk_name);
      END LOOP;
      ALTER TABLE public.ai_usage_ledger ALTER COLUMN file_id DROP NOT NULL;
      ALTER TABLE public.ai_usage_ledger
        ADD CONSTRAINT fk_ai_usage_ledger_file
        FOREIGN KEY (tenant_id, file_id)
        REFERENCES public.files (tenant_id, id)
        ON DELETE SET NULL (file_id);
    END
    $$;
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.sync_storage_blob_ref_count()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    BEGIN
      IF (TG_OP = 'DELETE' OR (
        TG_OP = 'UPDATE' AND (
          OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
          OR OLD.blob_sha256 IS DISTINCT FROM NEW.blob_sha256
        )
      )) AND OLD.blob_sha256 IS NOT NULL THEN
        UPDATE public.storage_blobs sb
           SET ref_count = GREATEST(sb.ref_count - 1, 0),
               gc_eligible_at = CASE
                 WHEN sb.ref_count - 1 <= 0 THEN
                   now() + make_interval(
                     secs => COALESCE(
                       (SELECT tp.cas_gc_grace_seconds
                          FROM public.tenant_policies tp
                         WHERE tp.tenant_id = OLD.tenant_id),
                       86400
                     )
                   )
                 ELSE NULL
               END,
               updated_at = now()
         WHERE sb.tenant_id = OLD.tenant_id
           AND sb.sha256 = OLD.blob_sha256;
      END IF;

      IF (TG_OP = 'INSERT' OR (
        TG_OP = 'UPDATE' AND (
          OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
          OR OLD.blob_sha256 IS DISTINCT FROM NEW.blob_sha256
        )
      )) AND NEW.blob_sha256 IS NOT NULL THEN
        UPDATE public.storage_blobs sb
           SET ref_count = sb.ref_count + 1,
               gc_eligible_at = NULL,
               updated_at = now()
         WHERE sb.tenant_id = NEW.tenant_id
           AND sb.sha256 = NEW.blob_sha256;
      END IF;

      IF TG_OP = 'DELETE' THEN
        RETURN OLD;
      END IF;
      RETURN NEW;
    END;
    $$;
  `.execute(db);

  await sql`DROP TRIGGER IF EXISTS trg_file_objects_sync_blob_ref_count ON file_objects`.execute(db);
  await sql`
    CREATE TRIGGER trg_file_objects_sync_blob_ref_count
      AFTER INSERT OR UPDATE OF tenant_id, blob_sha256 OR DELETE
      ON file_objects
      FOR EACH ROW
      EXECUTE FUNCTION public.sync_storage_blob_ref_count()
  `.execute(db);

  for (const table of CAS_TABLES) {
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
  await sql`
    DO $$
    BEGIN
      IF to_regclass('public.ai_usage_ledger') IS NOT NULL THEN
        ALTER TABLE public.ai_usage_ledger DROP CONSTRAINT IF EXISTS fk_ai_usage_ledger_file;
        DELETE FROM public.ai_usage_ledger WHERE file_id IS NULL;
        ALTER TABLE public.ai_usage_ledger ALTER COLUMN file_id SET NOT NULL;
        ALTER TABLE public.ai_usage_ledger
          ADD CONSTRAINT ai_usage_ledger_tenant_id_file_id_fkey
          FOREIGN KEY (tenant_id, file_id)
          REFERENCES public.files (tenant_id, id)
          ON DELETE CASCADE;
      END IF;
    END
    $$;
  `.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_file_objects_sync_blob_ref_count ON file_objects`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.sync_storage_blob_ref_count()`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_file_objects_tenant_legacy_object_key`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_file_objects_tenant_blob_sha256`.execute(db);
  await sql`
    ALTER TABLE file_objects
      DROP CONSTRAINT IF EXISTS fk_file_objects_storage_blob
  `.execute(db);
  await sql`
    ALTER TABLE file_objects
      DROP COLUMN IF EXISTS blob_sha256
  `.execute(db);
  await sql`
    ALTER TABLE tenant_policies
      DROP COLUMN IF EXISTS cas_gc_grace_seconds
  `.execute(db);

  for (const table of [...CAS_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
