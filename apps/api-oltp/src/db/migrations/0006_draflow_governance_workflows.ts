import { sql, type Kysely } from 'kysely';

const GOVERNANCE_WORKFLOW_TABLES = [
  'governance_rule_definitions',
  'governance_workflow_definitions',
  'governance_operations',
  'governance_workflow_runs',
  'governance_approval_requests',
  'file_tags',
  'file_share_grants',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS governance_rule_definitions (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      rule_id TEXT NOT NULL,
      revision INTEGER NOT NULL CHECK (revision >= 1),
      content_digest TEXT NOT NULL,
      definition_json JSONB NOT NULL,
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, rule_id, revision),
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS governance_workflow_definitions (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      definition_id TEXT NOT NULL,
      revision INTEGER NOT NULL CHECK (revision >= 1),
      name TEXT NOT NULL,
      trigger_event TEXT NOT NULL CHECK (
        trigger_event IN (
          'file.uploaded',
          'dlp.scan_completed',
          'file.classification_changed',
          'file.share_requested'
        )
      ),
      pinned_rule_id TEXT NOT NULL,
      pinned_rule_revision INTEGER NOT NULL CHECK (pinned_rule_revision >= 1),
      approval_policy_id TEXT NOT NULL,
      approval_policy_revision INTEGER NOT NULL CHECK (approval_policy_revision >= 1),
      auto_commit_when_unmatched BOOLEAN NOT NULL DEFAULT FALSE,
      workflow_json JSONB NOT NULL,
      content_digest TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, definition_id, revision),
      FOREIGN KEY (tenant_id, pinned_rule_id, pinned_rule_revision)
        REFERENCES governance_rule_definitions(tenant_id, rule_id, revision),
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_gov_workflow_defs_trigger_active
      ON governance_workflow_definitions (tenant_id, trigger_event, active, revision DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS governance_operations (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      idempotency_key TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      trigger_event TEXT NOT NULL CHECK (
        trigger_event IN (
          'file.uploaded',
          'dlp.scan_completed',
          'file.classification_changed',
          'file.share_requested'
        )
      ),
      definition_id TEXT NOT NULL,
      definition_revision INTEGER NOT NULL CHECK (definition_revision >= 1),
      target_type TEXT NOT NULL CHECK (target_type IN ('file')),
      target_id TEXT NOT NULL,
      target_version BIGINT NOT NULL CHECK (target_version >= 1),
      requested_by TEXT NOT NULL,
      purpose TEXT NOT NULL CHECK (purpose IN ('move', 'tag', 'share_allow', 'quarantine')),
      action_payload_json JSONB NOT NULL,
      status TEXT NOT NULL CHECK (
        status IN (
          'running',
          'pending_approval',
          'committed',
          'rejected',
          'canceled',
          'expired',
          'refused',
          'failed'
        )
      ),
      attempt_count INTEGER NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
      result_json JSONB NULL,
      failure_code TEXT NULL,
      failure_reason TEXT NULL,
      committed_at TIMESTAMPTZ NULL,
      canceled_at TIMESTAMPTZ NULL,
      canceled_by TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, idempotency_key),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, target_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id),
      FOREIGN KEY (tenant_id, definition_id, definition_revision)
        REFERENCES governance_workflow_definitions(tenant_id, definition_id, revision)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_gov_operations_target_status
      ON governance_operations (tenant_id, target_id, status, created_at DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS governance_workflow_runs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      definition_id TEXT NOT NULL,
      definition_revision INTEGER NOT NULL CHECK (definition_revision >= 1),
      status TEXT NOT NULL CHECK (
        status IN (
          'running',
          'waiting_approval',
          'waiting_command',
          'succeeded',
          'failed',
          'canceled'
        )
      ),
      wait_kind TEXT NULL,
      wait_request_json JSONB NULL,
      checkpoint_json JSONB NULL,
      rule_evidence_json JSONB NULL,
      run_data_json JSONB NULL,
      error_message TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, operation_id)
        REFERENCES governance_operations(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_gov_runs_operation
      ON governance_workflow_runs (tenant_id, operation_id, created_at DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS governance_approval_requests (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      approval_step_id TEXT NOT NULL,
      occurrence INTEGER NOT NULL DEFAULT 1 CHECK (occurrence >= 1),
      policy_id TEXT NOT NULL,
      policy_revision INTEGER NOT NULL CHECK (policy_revision >= 1),
      definition_id TEXT NOT NULL,
      definition_revision INTEGER NOT NULL CHECK (definition_revision >= 1),
      target_type TEXT NOT NULL CHECK (target_type IN ('file')),
      target_id TEXT NOT NULL,
      target_version BIGINT NOT NULL CHECK (target_version >= 1),
      purpose TEXT NOT NULL CHECK (purpose IN ('move', 'tag', 'share_allow', 'quarantine')),
      requested_by TEXT NOT NULL,
      status TEXT NOT NULL CHECK (
        status IN ('pending', 'approved', 'rejected', 'expired', 'canceled')
      ),
      decided_by TEXT NULL,
      decided_at TIMESTAMPTZ NULL,
      decision_reason TEXT NULL,
      receipt_digest TEXT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, operation_id, approval_step_id, occurrence),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, operation_id)
        REFERENCES governance_operations(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, run_id)
        REFERENCES governance_workflow_runs(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_gov_approvals_status_created
      ON governance_approval_requests (tenant_id, status, created_at DESC)
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS file_tags (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      file_id TEXT NOT NULL,
      tag TEXT NOT NULL,
      applied_by TEXT NOT NULL,
      operation_id TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (tenant_id, file_id, tag),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS file_share_grants (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      file_id TEXT NOT NULL,
      scope TEXT NOT NULL CHECK (scope IN ('internal_link', 'external_partner', 'company_read')),
      granted_by TEXT NOT NULL,
      approved_by TEXT NULL,
      operation_id TEXT NOT NULL,
      expires_at TIMESTAMPTZ NULL,
      revoked_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (tenant_id, operation_id),
      FOREIGN KEY (tenant_id, file_id) REFERENCES files(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  for (const table of GOVERNANCE_WORKFLOW_TABLES) {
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
  for (const table of [...GOVERNANCE_WORKFLOW_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
