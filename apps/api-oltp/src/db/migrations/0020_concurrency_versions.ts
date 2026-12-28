import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE folders
      ADD COLUMN IF NOT EXISTS ai_policy_generation BIGINT NOT NULL DEFAULT 0
  `.execute(db);

  await sql`
    ALTER TABLE permissions
      ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1
  `.execute(db);

  // Backfill historical deleted folder AI policy versions from immutable audit_logs
  // and lift any pre-0020 recreated folder_ai_policies rows whose policy_version would
  // otherwise collide with deleted history.
  // Inside a single atomic DO block, temporarily relaxing FORCE RLS under ACCESS EXCLUSIVE
  // lock lets a non-BYPASSRLS schema-owner migrator read/update every tenant row without
  // exposing unlocked state; non-owners fail loudly instead of silently updating 0 rows.
  await sql`
    DO $$
    DECLARE
      v_can_bypass boolean;
    BEGIN
      SELECT (rolsuper OR rolbypassrls) INTO v_can_bypass
        FROM pg_roles
       WHERE rolname = current_user;

      IF NOT COALESCE(v_can_bypass, false) THEN
        ALTER TABLE public.folders NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.folder_ai_policies NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.audit_logs NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.sync_upload_sessions NO FORCE ROW LEVEL SECURITY;
      END IF;

      UPDATE public.folders f
         SET ai_policy_generation = GREATEST(f.ai_policy_generation, hist.max_ver)
        FROM (
          SELECT tenant_id,
                 target_id AS folder_id,
                 MAX((metadata_json->>'deletedPolicyVersion')::bigint) AS max_ver
            FROM public.audit_logs
           WHERE action = 'folder_ai.policy_deleted'
             AND metadata_json ? 'deletedPolicyVersion'
             AND (metadata_json->>'deletedPolicyVersion') ~ '^[1-9][0-9]*$'
           GROUP BY tenant_id, target_id
        ) hist
       WHERE f.tenant_id = hist.tenant_id
         AND f.id = hist.folder_id
         AND f.ai_policy_generation < hist.max_ver;

      UPDATE public.folder_ai_policies p
         SET policy_version = f.ai_policy_generation + 1
        FROM public.folders f
       WHERE f.tenant_id = p.tenant_id
         AND f.id = p.folder_id
         AND p.policy_version <= f.ai_policy_generation;

      UPDATE public.sync_upload_sessions
         SET expected_sha256_required = true
       WHERE status = 'open'
         AND operation_id IS NULL
         AND expected_sha256_required = false
         AND expected_sha256 <> repeat('0', 64);

      IF NOT COALESCE(v_can_bypass, false) THEN
        ALTER TABLE public.folders FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.folder_ai_policies FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.audit_logs FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.sync_upload_sessions FORCE ROW LEVEL SECURITY;
      END IF;
    END
    $$;
  `.execute(db);
}

/**
 * NOTE: Production rollback should prefer application-only rollback while keeping
 * these additive columns intact. Running `down()` followed by `up()` drops and
 * resets accumulated generation and permission version counters.
 */
export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE permissions
      DROP COLUMN IF EXISTS version
  `.execute(db);

  await sql`
    ALTER TABLE folders
      DROP COLUMN IF EXISTS ai_policy_generation
  `.execute(db);
}
