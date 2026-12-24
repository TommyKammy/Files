import { sql, type Kysely } from 'kysely';

const FOLDER_AI_POLICY_TABLES = [
  'folder_ai_policies',
  'ai_classification_jobs',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS folder_ai_policies (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      folder_id TEXT NOT NULL,
      policy_version BIGINT NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
      classification_requirement TEXT NOT NULL DEFAULT 'optional'
        CHECK (classification_requirement IN ('optional', 'inherit_or_explicit', 'explicit_required')),
      unset_fallback_action TEXT NOT NULL DEFAULT 'reject'
        CHECK (unset_fallback_action IN ('reject', 'manual_review')),
      ai_mode TEXT NOT NULL DEFAULT 'inherit'
        CHECK (ai_mode IN ('inherit', 'disabled', 'metadata_only', 'content_excerpt')),
      allowed_route_ids TEXT[] NULL
        CHECK (
          allowed_route_ids IS NULL
          OR array_ndims(allowed_route_ids) IS NULL
          OR (
            array_ndims(allowed_route_ids) = 1
            AND array_position(allowed_route_ids, NULL) IS NULL
            AND NOT ('' = ANY(allowed_route_ids))
            AND cardinality(allowed_route_ids) <= 32
          )
        ),
      auto_enqueue_on_upload BOOLEAN NOT NULL DEFAULT true,
      updated_by TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, folder_id),
      FOREIGN KEY (tenant_id, folder_id) REFERENCES folders(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, updated_by) REFERENCES users(tenant_id, id) ON DELETE SET NULL (updated_by)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS ai_classification_jobs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      file_id TEXT NOT NULL,
      file_version BIGINT NOT NULL CHECK (file_version >= 1),
      version_id TEXT NOT NULL,
      folder_id TEXT NULL,
      operation_id TEXT NOT NULL,
      policy_version BIGINT NOT NULL DEFAULT 0 CHECK (policy_version >= 0),
      policy_fingerprint TEXT NOT NULL,
      effective_ai_mode TEXT NOT NULL
        CHECK (effective_ai_mode IN ('disabled', 'metadata_only', 'content_excerpt')),
      allowed_route_ids TEXT[] NULL
        CHECK (
          allowed_route_ids IS NULL
          OR array_ndims(allowed_route_ids) IS NULL
          OR (
            array_ndims(allowed_route_ids) = 1
            AND array_position(allowed_route_ids, NULL) IS NULL
            AND NOT ('' = ANY(allowed_route_ids))
            AND cardinality(allowed_route_ids) <= 32
          )
        ),
      status TEXT NOT NULL
        CHECK (
          status IN (
            'queued',
            'running',
            'completed',
            'skipped_policy',
            'skipped_classified',
            'cancelled_revoked',
            'stale_discarded',
            'deferred_policy_unavailable',
            'failed'
          )
        ),
      decision_reason TEXT NOT NULL,
      route_id TEXT NULL,
      destination_zone TEXT NULL
        CHECK (destination_zone IS NULL OR destination_zone IN ('local_closed', 'external_cloud')),
      suggestion_id TEXT NULL,
      attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
      max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
      last_error_code TEXT NULL,
      lease_token TEXT NULL,
      lease_expires_at TIMESTAMPTZ NULL,
      requested_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      completed_at TIMESTAMPTZ NULL,
      UNIQUE (tenant_id, file_id, file_version),
      UNIQUE (tenant_id, operation_id),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, folder_id) REFERENCES folders(tenant_id, id) ON DELETE SET NULL (folder_id),
      FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_classification_jobs_folder_status
      ON ai_classification_jobs (tenant_id, folder_id, status, created_at DESC)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_classification_jobs_file
      ON ai_classification_jobs (tenant_id, file_id, created_at DESC)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_classification_jobs_lease
      ON ai_classification_jobs (tenant_id, status, lease_expires_at)
  `.execute(db);

  for (const table of FOLDER_AI_POLICY_TABLES) {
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
  for (const table of [...FOLDER_AI_POLICY_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
