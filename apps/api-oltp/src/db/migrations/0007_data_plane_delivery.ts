import { sql, type Kysely } from 'kysely';

const DELIVERY_TABLES = ['file_objects'] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS file_objects (
      tenant_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      file_version BIGINT NOT NULL CHECK (file_version >= 1),
      object_key TEXT NOT NULL CHECK (length(object_key) BETWEEN 1 AND 1024),
      content_sha256 TEXT NOT NULL CHECK (content_sha256 ~ '^[0-9a-fA-F]{64}$'),
      size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, file_id, file_version),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  for (const table of DELIVERY_TABLES) {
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
  for (const table of [...DELIVERY_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
