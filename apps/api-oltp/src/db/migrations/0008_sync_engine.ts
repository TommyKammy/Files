import { sql, type Kysely } from 'kysely';

const SYNC_TABLES = [
  'sync_changes',
  'tenant_sync_horizons',
  'sync_upload_sessions',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS sync_changes (
      seq BIGSERIAL PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      entity_type TEXT NOT NULL
        CHECK (entity_type IN ('folder', 'file', 'permission', 'user')),
      entity_id TEXT NOT NULL,
      folder_id TEXT,
      action TEXT NOT NULL,
      payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_sync_changes_tenant_seq
      ON sync_changes (tenant_id, seq)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS tenant_sync_horizons (
      tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      purged_before_seq BIGINT NOT NULL DEFAULT 0 CHECK (purged_before_seq >= 0),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS sync_upload_sessions (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      folder_id TEXT NOT NULL,
      file_id TEXT,
      file_name TEXT NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
      relative_path TEXT NOT NULL CHECK (length(relative_path) BETWEEN 1 AND 1024),
      mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
      expected_version BIGINT CHECK (expected_version IS NULL OR expected_version >= 1),
      expected_sha256 TEXT NOT NULL CHECK (expected_sha256 ~ '^[0-9a-f]{64}$'),
      total_size_bytes BIGINT NOT NULL CHECK (total_size_bytes >= 0),
      chunk_size_bytes INTEGER NOT NULL CHECK (chunk_size_bytes BETWEEN 4096 AND 8388608),
      chunk_count INTEGER NOT NULL CHECK (chunk_count BETWEEN 1 AND 4096),
      uploaded_chunks_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'committed', 'aborted')),
      authz_epoch TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, id),
      FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id),
      FOREIGN KEY (tenant_id, folder_id) REFERENCES folders(tenant_id, id)
    )
  `.execute(db);

  for (const table of SYNC_TABLES) {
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
  for (const table of [...SYNC_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
