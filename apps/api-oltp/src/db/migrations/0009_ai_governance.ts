import { sql, type Kysely } from 'kysely';

const AI_GOVERNANCE_TABLES = [
  'ai_classification_suggestions',
  'ai_usage_ledger',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE tenant_policies
      ADD COLUMN IF NOT EXISTS ai_classification_mode TEXT NOT NULL DEFAULT 'disabled'
        CHECK (ai_classification_mode IN ('disabled', 'metadata_only', 'content_excerpt')),
      ADD COLUMN IF NOT EXISTS ai_allow_internal_external_cloud BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS ai_allow_public_external_cloud BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS ai_auto_apply_threshold DOUBLE PRECISION NULL
        CHECK (ai_auto_apply_threshold IS NULL OR (ai_auto_apply_threshold >= 0.5 AND ai_auto_apply_threshold <= 1.0)),
      ADD COLUMN IF NOT EXISTS ai_approved_external_regions TEXT[] NOT NULL DEFAULT '{}',
      ADD COLUMN IF NOT EXISTS ai_max_concurrent_requests INTEGER NOT NULL DEFAULT 4
        CHECK (ai_max_concurrent_requests BETWEEN 1 AND 64),
      ADD COLUMN IF NOT EXISTS ai_daily_request_budget INTEGER NOT NULL DEFAULT 1000
        CHECK (ai_daily_request_budget BETWEEN 1 AND 1000000)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS ai_classification_suggestions (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      file_version BIGINT NOT NULL CHECK (file_version >= 1),
      suggested_label TEXT NOT NULL CHECK (suggested_label IN ('confidential', 'internal', 'public')),
      confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
      reason TEXT NOT NULL,
      data_scope TEXT NOT NULL CHECK (data_scope IN ('approved_public', 'internal_cloud_allowed', 'confidential_local_only', 'prohibited_unknown')),
      destination_zone TEXT NOT NULL CHECK (destination_zone IN ('local_closed', 'external_cloud')),
      route_id TEXT NOT NULL,
      model_name TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending_review', 'auto_applied', 'accepted', 'rejected')),
      requested_by TEXT NOT NULL,
      decided_by TEXT NULL,
      decided_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, operation_id),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id),
      FOREIGN KEY (tenant_id, decided_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_suggestions_file
      ON ai_classification_suggestions (tenant_id, file_id, created_at DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS ai_usage_ledger (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      file_id TEXT NOT NULL,
      data_scope TEXT NOT NULL CHECK (data_scope IN ('approved_public', 'internal_cloud_allowed', 'confidential_local_only', 'prohibited_unknown')),
      destination_zone TEXT NULL CHECK (destination_zone IS NULL OR destination_zone IN ('local_closed', 'external_cloud')),
      route_id TEXT NULL,
      outcome TEXT NOT NULL CHECK (outcome IN ('pending', 'allowed', 'blocked_egress', 'failed', 'stale_discarded')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_usage_ledger_tenant_day
      ON ai_usage_ledger (tenant_id, created_at DESC, outcome)
  `.execute(db);

  for (const table of AI_GOVERNANCE_TABLES) {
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
  for (const table of [...AI_GOVERNANCE_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
  await sql`
    ALTER TABLE tenant_policies
      DROP COLUMN IF EXISTS ai_daily_request_budget,
      DROP COLUMN IF EXISTS ai_max_concurrent_requests,
      DROP COLUMN IF EXISTS ai_approved_external_regions,
      DROP COLUMN IF EXISTS ai_auto_apply_threshold,
      DROP COLUMN IF EXISTS ai_allow_public_external_cloud,
      DROP COLUMN IF EXISTS ai_allow_internal_external_cloud,
      DROP COLUMN IF EXISTS ai_classification_mode
  `.execute(db);
}
