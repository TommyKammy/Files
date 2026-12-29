import { sql, type Kysely } from 'kysely';

const HISTORY_TABLE = 'tenant_policy_change_history';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE tenant_policies
      ADD COLUMN IF NOT EXISTS external_share_expiry_mode TEXT NOT NULL DEFAULT 'required',
      ADD COLUMN IF NOT EXISTS external_share_max_expiry_days INTEGER NULL
  `.execute(db);

  await sql`
    DO $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'chk_tenant_policies_ext_share_mode'
           AND conrelid = 'tenant_policies'::regclass
      ) THEN
        ALTER TABLE tenant_policies
          ADD CONSTRAINT chk_tenant_policies_ext_share_mode
          CHECK (external_share_expiry_mode IN ('required', 'optional', 'disabled'));
      END IF;

      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'chk_tenant_policies_ext_share_max_days'
           AND conrelid = 'tenant_policies'::regclass
      ) THEN
        ALTER TABLE tenant_policies
          ADD CONSTRAINT chk_tenant_policies_ext_share_max_days
          CHECK (
            external_share_max_expiry_days IS NULL
            OR (
              external_share_max_expiry_days >= 1
              AND external_share_max_expiry_days <= 3650
            )
          );
      END IF;

      IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'chk_tenant_policies_ext_share_disabled_no_max'
           AND conrelid = 'tenant_policies'::regclass
      ) THEN
        ALTER TABLE tenant_policies
          ADD CONSTRAINT chk_tenant_policies_ext_share_disabled_no_max
          CHECK (
            external_share_expiry_mode <> 'disabled'
            OR external_share_max_expiry_days IS NULL
          );
      END IF;
    END
    $$;
  `.execute(db);

  await sql`
    ALTER TABLE permissions
      ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NULL,
      ADD COLUMN IF NOT EXISTS reactivated_at TIMESTAMPTZ NULL
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_permissions_expires_at
      ON permissions (tenant_id, expires_at)
      WHERE expires_at IS NOT NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS tenant_policy_change_history (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_email TEXT NULL,
      policy_field TEXT NOT NULL,
      previous_mode TEXT NOT NULL CHECK (previous_mode IN ('required', 'optional', 'disabled')),
      new_mode TEXT NOT NULL CHECK (new_mode IN ('required', 'optional', 'disabled')),
      previous_max_days INTEGER NULL CHECK (
        previous_max_days IS NULL
        OR (previous_max_days >= 1 AND previous_max_days <= 3650)
      ),
      new_max_days INTEGER NULL CHECK (
        new_max_days IS NULL
        OR (new_max_days >= 1 AND new_max_days <= 3650)
      ),
      reason TEXT NULL CHECK (
        (
          (
            (previous_mode = 'required' AND new_mode IN ('optional', 'disabled'))
            OR (
              previous_mode = 'required'
              AND new_mode = 'required'
              AND previous_max_days IS NOT NULL
              AND (new_max_days IS NULL OR new_max_days > previous_max_days)
            )
          )
          AND reason IS NOT NULL
          AND length(btrim(reason)) >= 1
          AND length(reason) <= 1000
        )
        OR NOT (
          (previous_mode = 'required' AND new_mode IN ('optional', 'disabled'))
          OR (
            previous_mode = 'required'
            AND new_mode = 'required'
            AND previous_max_days IS NOT NULL
            AND (new_max_days IS NULL OR new_max_days > previous_max_days)
          )
        )
      ),
      affected_share_count INTEGER NOT NULL DEFAULT 0 CHECK (affected_share_count >= 0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_tenant_policy_change_history_tenant_time
      ON tenant_policy_change_history (tenant_id, created_at DESC, id DESC)
  `.execute(db);

  await sql.raw(`ALTER TABLE ${HISTORY_TABLE} ENABLE ROW LEVEL SECURITY`).execute(db);
  await sql.raw(`ALTER TABLE ${HISTORY_TABLE} FORCE ROW LEVEL SECURITY`).execute(db);
  await sql.raw(`DROP POLICY IF EXISTS tenant_isolation_${HISTORY_TABLE} ON ${HISTORY_TABLE}`).execute(db);
  await sql.raw(`
    CREATE POLICY tenant_isolation_${HISTORY_TABLE} ON ${HISTORY_TABLE}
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
  await sql.raw(`DROP TABLE IF EXISTS ${HISTORY_TABLE} CASCADE`).execute(db);
  await sql`DROP INDEX IF EXISTS idx_permissions_expires_at`.execute(db);
  await sql`
    ALTER TABLE permissions
      DROP COLUMN IF EXISTS reactivated_at,
      DROP COLUMN IF EXISTS expires_at
  `.execute(db);
  await sql`
    ALTER TABLE tenant_policies
      DROP CONSTRAINT IF EXISTS chk_tenant_policies_ext_share_disabled_no_max,
      DROP CONSTRAINT IF EXISTS chk_tenant_policies_ext_share_max_days,
      DROP CONSTRAINT IF EXISTS chk_tenant_policies_ext_share_mode,
      DROP COLUMN IF EXISTS external_share_max_expiry_days,
      DROP COLUMN IF EXISTS external_share_expiry_mode
  `.execute(db);
}
