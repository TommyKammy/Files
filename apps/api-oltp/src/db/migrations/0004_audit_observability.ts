import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE audit_logs
      ADD COLUMN IF NOT EXISTS scope_snapshot_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN IF NOT EXISTS correlation_id TEXT
  `.execute(db);

  await sql`
    ALTER TABLE outbox_events
      ADD COLUMN IF NOT EXISTS scope_snapshot_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      ADD COLUMN IF NOT EXISTS delivered_ref TEXT
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_outbox_dead_letter
      ON outbox_events (tenant_id, created_at)
      WHERE status = 'dead_letter'
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_operation
      ON audit_logs (tenant_id, operation_id)
      WHERE operation_id IS NOT NULL
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP INDEX IF EXISTS idx_audit_logs_tenant_operation`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_outbox_dead_letter`.execute(db);

  await sql`
    ALTER TABLE outbox_events
      DROP COLUMN IF EXISTS delivered_ref,
      DROP COLUMN IF EXISTS scope_snapshot_json
  `.execute(db);

  await sql`
    ALTER TABLE audit_logs
      DROP COLUMN IF EXISTS correlation_id,
      DROP COLUMN IF EXISTS scope_snapshot_json
  `.execute(db);
}
