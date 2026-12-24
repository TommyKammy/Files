import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  // 1. Add immutable external `version_id` (UUID) and per-version `mime_type`
  // on `file_objects` in a single DDL statement so non-BYPASSRLS migrators are
  // unaffected by FORCE RLS.
  await sql`
    ALTER TABLE file_objects
      ADD COLUMN IF NOT EXISTS version_id TEXT NOT NULL DEFAULT gen_random_uuid()::text,
      ADD COLUMN IF NOT EXISTS mime_type TEXT NULL
  `.execute(db);

  await sql`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_file_objects_tenant_file_version_id
      ON file_objects (tenant_id, file_id, version_id)
  `.execute(db);

  // Backfill `file_objects.mime_type` and `files.current_version_id` safely even when
  // migrations run under a non-BYPASSRLS schema-owner role.
  // Inside a single atomic DO block, temporarily relaxing FORCE RLS under ACCESS EXCLUSIVE
  // lock lets the table owner update every tenant row without exposing unlocked state;
  // non-owners fail loudly instead of silently updating 0 rows.
  await sql`
    DO $$
    DECLARE
      v_can_bypass boolean;
    BEGIN
      SELECT (rolsuper OR rolbypassrls) INTO v_can_bypass
        FROM pg_roles
       WHERE rolname = current_user;

      IF NOT COALESCE(v_can_bypass, false) THEN
        ALTER TABLE public.files NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.file_objects NO FORCE ROW LEVEL SECURITY;
      END IF;

      UPDATE public.file_objects fo
         SET mime_type = f.mime_type
        FROM public.files f
       WHERE f.tenant_id = fo.tenant_id
         AND f.id = fo.file_id
         AND fo.mime_type IS NULL;

      UPDATE public.files f
         SET current_version_id = fo.version_id
        FROM public.file_objects fo
       WHERE fo.tenant_id = f.tenant_id
         AND fo.file_id = f.id
         AND fo.file_version = f.version
         AND f.current_version_id IS DISTINCT FROM fo.version_id;

      IF NOT COALESCE(v_can_bypass, false) THEN
        ALTER TABLE public.files FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.file_objects FORCE ROW LEVEL SECURITY;
      END IF;
    END
    $$;
  `.execute(db);

  // 2. Extend `sync_upload_sessions` for enforced server-side SHA-256 verification,
  // requested classification floor, and linkage back to `upload_operations`.
  await sql`
    ALTER TABLE sync_upload_sessions
      ADD COLUMN IF NOT EXISTS expected_sha256_required BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS requested_classification TEXT NULL,
      ADD COLUMN IF NOT EXISTS operation_id TEXT NULL
  `.execute(db);

  await sql`
    DO $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'chk_sync_upload_sessions_requested_classification'
           AND conrelid = 'public.sync_upload_sessions'::regclass
      ) THEN
        ALTER TABLE sync_upload_sessions
          ADD CONSTRAINT chk_sync_upload_sessions_requested_classification
          CHECK (
            requested_classification IS NULL
            OR requested_classification IN ('unset', 'public', 'internal', 'confidential')
          );
      END IF;
    END
    $$;
  `.execute(db);

  // 3. Create `upload_operations` table (43rd FORCE RLS table) keyed by
  // `(tenant_id, actor_id, operation_id)` so token rotation does not break idempotency.
  await sql`
    CREATE TABLE IF NOT EXISTS upload_operations (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      actor_id TEXT NOT NULL,
      operation_id TEXT NOT NULL CHECK (length(trim(operation_id)) BETWEEN 1 AND 128),
      request_fingerprint TEXT NOT NULL CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'),
      folder_id TEXT NOT NULL,
      target_file_id TEXT NULL,
      file_name TEXT NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
      mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      requested_classification TEXT NULL CHECK (
        requested_classification IS NULL
        OR requested_classification IN ('unset', 'public', 'internal', 'confidential')
      ),
      conflict_policy TEXT NOT NULL CHECK (conflict_policy IN ('fail', 'rename', 'new_version')),
      expected_base_version_id TEXT NULL,
      expected_sha256 TEXT NULL CHECK (expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'),
      session_id TEXT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN ('pending', 'verifying', 'completed', 'failed', 'expired')
      ),
      retryable BOOLEAN NOT NULL DEFAULT true,
      failure_code TEXT NULL,
      file_id TEXT NULL,
      version_id TEXT NULL,
      version_num BIGINT NULL CHECK (version_num IS NULL OR version_num >= 1),
      sha256 TEXT NULL CHECK (sha256 IS NULL OR sha256 ~ '^[0-9a-f]{64}$'),
      committed_size_bytes BIGINT NULL CHECK (committed_size_bytes IS NULL OR committed_size_bytes >= 0),
      classification TEXT NULL CHECK (
        classification IS NULL
        OR classification IN ('unset', 'public', 'internal', 'confidential')
      ),
      completed_at TIMESTAMPTZ NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      retention_until TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      CHECK (retention_until >= expires_at),
      PRIMARY KEY (tenant_id, actor_id, operation_id),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, session_id)
        REFERENCES sync_upload_sessions(tenant_id, id)
        ON DELETE SET NULL (session_id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_upload_operations_tenant_session
      ON upload_operations (tenant_id, session_id)
      WHERE session_id IS NOT NULL
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_upload_operations_tenant_retention
      ON upload_operations (tenant_id, retention_until)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_upload_operations_tenant_pending_exp
      ON upload_operations (tenant_id, expires_at)
      WHERE status IN ('pending', 'verifying')
  `.execute(db);

  await sql`ALTER TABLE upload_operations ENABLE ROW LEVEL SECURITY`.execute(db);
  await sql`ALTER TABLE upload_operations FORCE ROW LEVEL SECURITY`.execute(db);
  await sql`DROP POLICY IF EXISTS tenant_isolation_upload_operations ON upload_operations`.execute(db);
  await sql`
    CREATE POLICY tenant_isolation_upload_operations ON upload_operations
      USING (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
      )
      WITH CHECK (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
      )
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TABLE IF EXISTS upload_operations CASCADE`.execute(db);
  await sql`
    ALTER TABLE sync_upload_sessions
      DROP CONSTRAINT IF EXISTS chk_sync_upload_sessions_requested_classification
  `.execute(db);
  await sql`
    ALTER TABLE sync_upload_sessions
      DROP COLUMN IF EXISTS operation_id,
      DROP COLUMN IF EXISTS requested_classification,
      DROP COLUMN IF EXISTS expected_sha256_required
  `.execute(db);
  await sql`DROP INDEX IF EXISTS uq_file_objects_tenant_file_version_id`.execute(db);
  await sql`
    ALTER TABLE file_objects
      DROP COLUMN IF EXISTS mime_type,
      DROP COLUMN IF EXISTS version_id
  `.execute(db);
}
