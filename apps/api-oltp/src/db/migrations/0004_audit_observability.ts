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

  // Aggregate-only sink backlog reader for monitoring gauges (`OBS-03` / `AC-28`).
  // Never exposes tenant IDs, payloads, or individual rows; callable only by
  // explicitly granted runtime roles.
  await sql`
    CREATE OR REPLACE FUNCTION public.get_outbox_sink_backlog_summary()
    RETURNS TABLE (
      sink TEXT,
      pending_count BIGINT,
      processing_count BIGINT,
      dead_letter_count BIGINT,
      oldest_pending_age_ms BIGINT
    )
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
      SELECT
        sink,
        COUNT(*) FILTER (WHERE status = 'pending')::bigint AS pending_count,
        COUNT(*) FILTER (WHERE status = 'processing')::bigint AS processing_count,
        COUNT(*) FILTER (WHERE status = 'dead_letter')::bigint AS dead_letter_count,
        FLOOR(
          GREATEST(
            0,
            COALESCE(
              EXTRACT(
                EPOCH FROM (now() - MIN(created_at) FILTER (WHERE status IN ('pending', 'processing')))
              ) * 1000,
              0
            )
          )
        )::bigint AS oldest_pending_age_ms
      FROM public.outbox_events
      WHERE status IN ('pending', 'processing', 'dead_letter')
      GROUP BY sink;
    $$
  `.execute(db);

  await sql`REVOKE ALL ON FUNCTION public.get_outbox_sink_backlog_summary() FROM PUBLIC`.execute(db);
  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_outbox_backlog_owner') THEN
        EXECUTE 'GRANT SELECT ON TABLE public.outbox_events TO files_outbox_backlog_owner';
        EXECUTE 'ALTER FUNCTION public.get_outbox_sink_backlog_summary() OWNER TO files_outbox_backlog_owner';
      END IF;
    END
    $$;
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP FUNCTION IF EXISTS public.get_outbox_sink_backlog_summary()`.execute(db);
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
