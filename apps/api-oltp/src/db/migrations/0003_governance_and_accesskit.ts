import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE tenant_policies
      ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
      ADD COLUMN IF NOT EXISTS siem_hmac_key_encrypted TEXT
  `.execute(db);

  await sql`
    CREATE TABLE dlp_rules (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      pattern TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('alert', 'quarantine', 'block')),
      severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
      enabled BOOLEAN NOT NULL DEFAULT true,
      system_managed BOOLEAN NOT NULL DEFAULT false,
      owner_id TEXT NOT NULL,
      diagnostic_hint TEXT NOT NULL DEFAULT '',
      webhook_secret_hash TEXT NOT NULL DEFAULT '',
      version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
      deleted_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_dlp_rules_tenant
      ON dlp_rules (tenant_id, deleted_at, created_at DESC, id ASC)
  `.execute(db);

  await sql`ALTER TABLE dlp_rules ENABLE ROW LEVEL SECURITY`.execute(db);
  await sql`ALTER TABLE dlp_rules FORCE ROW LEVEL SECURITY`.execute(db);
  await sql.raw(`
    CREATE POLICY tenant_isolation_dlp_rules ON dlp_rules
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

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TABLE IF EXISTS dlp_rules CASCADE`.execute(db);
  await sql`
    ALTER TABLE tenant_policies
      DROP COLUMN IF EXISTS siem_hmac_key_encrypted,
      DROP COLUMN IF EXISTS version
  `.execute(db);
}
