import { sql, type Kysely } from 'kysely';

const AUTH_SCIM_RLS_TABLES = ['sessions', 'scim_tokens'] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS idp_issuer TEXT NULL,
      ADD COLUMN IF NOT EXISTS external_idp_id TEXT NULL,
      ADD COLUMN IF NOT EXISTS department TEXT NULL
  `.execute(db);

  await sql`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_users_tenant_idp
      ON users (tenant_id, idp_issuer, external_idp_id)
      WHERE idp_issuer IS NOT NULL AND external_idp_id IS NOT NULL
  `.execute(db);

  await sql`
    ALTER TABLE groups
      ADD COLUMN IF NOT EXISTS external_idp_id TEXT NULL
  `.execute(db);

  await sql`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_groups_tenant_ext_idp
      ON groups (tenant_id, external_idp_id)
      WHERE external_idp_id IS NOT NULL
  `.execute(db);

  await sql`
    ALTER TABLE tenant_policies
      ADD COLUMN IF NOT EXISTS sso_require_login BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS sso_allowed_domains TEXT[] NOT NULL DEFAULT '{}'
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      idp_issuer TEXT NULL,
      ip_address TEXT NULL,
      user_agent TEXT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      revoked_at TIMESTAMPTZ NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_sessions_tenant_user_active
      ON sessions (tenant_id, user_id)
      WHERE revoked_at IS NULL
  `.execute(db);

  await sql`
    CREATE TABLE IF NOT EXISTS scim_tokens (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      idp_issuer TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      last_used_at TIMESTAMPTZ NULL,
      revoked_at TIMESTAMPTZ NULL,
      created_by TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id) ON DELETE SET NULL
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_scim_tokens_tenant_active
      ON scim_tokens (tenant_id, created_at DESC)
  `.execute(db);

  for (const table of AUTH_SCIM_RLS_TABLES) {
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

  // Exact-match credential hash / tenant existence lookup functions for pre-tenant auth.
  // Never accept client-supplied X-Tenant-Id headers for session or SCIM resolution.
  await sql`
    CREATE OR REPLACE FUNCTION public.lookup_session_tenant_by_token_hash(p_token_hash TEXT)
    RETURNS TABLE (
      session_id TEXT,
      tenant_id TEXT,
      user_id TEXT
    )
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
      SELECT s.id, s.tenant_id, s.user_id
        FROM public.sessions s
       WHERE s.token_hash = p_token_hash
         AND s.revoked_at IS NULL
         AND s.expires_at > now()
       LIMIT 1;
    $$
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.lookup_scim_token_by_hash(p_token_hash TEXT)
    RETURNS TABLE (
      id TEXT,
      tenant_id TEXT,
      idp_issuer TEXT,
      name TEXT,
      last_used_at TIMESTAMPTZ
    )
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
      SELECT t.id, t.tenant_id, t.idp_issuer, t.name, t.last_used_at
        FROM public.scim_tokens t
       WHERE t.token_hash = p_token_hash
         AND t.revoked_at IS NULL
       LIMIT 1;
    $$
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.lookup_tenant_exists(p_tenant_id TEXT)
    RETURNS BOOLEAN
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
      SELECT EXISTS (
        SELECT 1
          FROM public.tenants t
         WHERE t.id = p_tenant_id
      );
    $$
  `.execute(db);

  await sql`REVOKE ALL ON FUNCTION public.lookup_session_tenant_by_token_hash(TEXT) FROM PUBLIC`.execute(db);
  await sql`REVOKE ALL ON FUNCTION public.lookup_scim_token_by_hash(TEXT) FROM PUBLIC`.execute(db);
  await sql`REVOKE ALL ON FUNCTION public.lookup_tenant_exists(TEXT) FROM PUBLIC`.execute(db);

  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_auth_lookup_owner') THEN
        EXECUTE 'GRANT SELECT ON TABLE public.sessions, public.scim_tokens, public.tenants TO files_auth_lookup_owner';
        EXECUTE 'ALTER FUNCTION public.lookup_session_tenant_by_token_hash(TEXT) OWNER TO files_auth_lookup_owner';
        EXECUTE 'ALTER FUNCTION public.lookup_scim_token_by_hash(TEXT) OWNER TO files_auth_lookup_owner';
        EXECUTE 'ALTER FUNCTION public.lookup_tenant_exists(TEXT) OWNER TO files_auth_lookup_owner';
      END IF;
    END
    $$;
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP FUNCTION IF EXISTS public.lookup_tenant_exists(TEXT)`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.lookup_scim_token_by_hash(TEXT)`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.lookup_session_tenant_by_token_hash(TEXT)`.execute(db);

  for (const table of [...AUTH_SCIM_RLS_TABLES].reverse()) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }

  await sql`
    ALTER TABLE tenant_policies
      DROP COLUMN IF EXISTS sso_allowed_domains,
      DROP COLUMN IF EXISTS sso_require_login
  `.execute(db);

  await sql`DROP INDEX IF EXISTS uq_groups_tenant_ext_idp`.execute(db);
  await sql`
    ALTER TABLE groups
      DROP COLUMN IF EXISTS external_idp_id
  `.execute(db);

  await sql`DROP INDEX IF EXISTS uq_users_tenant_idp`.execute(db);
  await sql`
    ALTER TABLE users
      DROP COLUMN IF EXISTS department,
      DROP COLUMN IF EXISTS external_idp_id,
      DROP COLUMN IF EXISTS idp_issuer
  `.execute(db);
}
