import { sql, type Kysely } from 'kysely';

const NOTE_TABLES = [
  'note_documents',
  'note_versions',
  'note_attachments',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS note_documents (
      tenant_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      doc_schema_version INTEGER NOT NULL DEFAULT 1 CHECK (doc_schema_version >= 1),
      current_version_num INTEGER NOT NULL DEFAULT 1 CHECK (current_version_num >= 1),
      doc_json JSONB NOT NULL,
      content_sha256 TEXT NOT NULL,
      plain_text_excerpt TEXT NOT NULL DEFAULT '',
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      updated_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, file_id),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, updated_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS note_versions (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      version_num INTEGER NOT NULL CHECK (version_num >= 1),
      doc_schema_version INTEGER NOT NULL DEFAULT 1 CHECK (doc_schema_version >= 1),
      doc_json JSONB NOT NULL,
      content_sha256 TEXT NOT NULL,
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      comment TEXT NULL,
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, file_id, version_num),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_note_versions_file_ver
      ON note_versions (tenant_id, file_id, version_num DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS note_attachments (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      file_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
      content_sha256 TEXT NOT NULL,
      object_key TEXT NOT NULL,
      uploaded_by TEXT NOT NULL,
      deleted_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, uploaded_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_note_attachments_file
      ON note_attachments (tenant_id, file_id, created_at DESC)
      WHERE deleted_at IS NULL
  `.execute(db);

  for (const table of NOTE_TABLES) {
    await sql.raw(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`).execute(db);
    await sql.raw(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`).execute(db);
    await sql.raw(`DROP POLICY IF EXISTS tenant_isolation ON ${table}`).execute(db);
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
  for (const table of [...NOTE_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
