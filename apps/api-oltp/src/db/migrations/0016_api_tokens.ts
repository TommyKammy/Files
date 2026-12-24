import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 120),
      purpose TEXT NOT NULL DEFAULT '' CHECK (length(purpose) <= 500),
      token_prefix TEXT NOT NULL CHECK (length(token_prefix) BETWEEN 8 AND 24),
      token_hash TEXT NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
      scopes TEXT[] NOT NULL CHECK (
        array_ndims(scopes) = 1
        AND cardinality(scopes) >= 1
        AND array_position(scopes, NULL) IS NULL
        AND scopes <@ ARRAY[
          'folders:read',
          'files:metadata:read',
          'files:versions:read',
          'files:content:read',
          'files:create',
          'files:version:create',
          'search:read'
        ]::text[]
      ),
      folder_ids TEXT[] NOT NULL CHECK (
        array_ndims(folder_ids) = 1
        AND cardinality(folder_ids) >= 1
        AND cardinality(folder_ids) <= 100
        AND array_position(folder_ids, NULL) IS NULL
        AND NOT ('' = ANY(folder_ids))
      ),
      include_subfolders BOOLEAN NOT NULL DEFAULT false,
      expires_at TIMESTAMPTZ NOT NULL,
      last_used_at TIMESTAMPTZ NULL,
      revoked_at TIMESTAMPTZ NULL,
      revoked_by TEXT NULL,
      rotated_from_id TEXT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      CHECK (expires_at > created_at),
      CHECK (rotated_from_id IS NULL OR rotated_from_id <> id),
      CHECK (revoked_by IS NULL OR revoked_at IS NOT NULL),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, revoked_by) REFERENCES users(tenant_id, id) ON DELETE SET NULL (revoked_by),
      FOREIGN KEY (tenant_id, rotated_from_id) REFERENCES api_tokens(tenant_id, id) ON DELETE SET NULL (rotated_from_id)
    )
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_api_tokens_tenant_user_created
      ON api_tokens (tenant_id, user_id, created_at DESC, id DESC)
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_api_tokens_tenant_active
      ON api_tokens (tenant_id, expires_at)
      WHERE revoked_at IS NULL
  `.execute(db);

  await sql`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_api_tokens_tenant_rotated_from
      ON api_tokens (tenant_id, rotated_from_id)
      WHERE rotated_from_id IS NOT NULL
  `.execute(db);

  // Bind API-token upload sessions to their originating token so out-of-scope
  // tokens cannot hijack or abort another credential's open upload session.
  await sql`
    ALTER TABLE sync_upload_sessions
      ADD COLUMN IF NOT EXISTS api_token_id TEXT NULL
  `.execute(db);
  await sql`
    DO $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'fk_sync_upload_sessions_api_token'
           AND conrelid = 'public.sync_upload_sessions'::regclass
      ) THEN
        ALTER TABLE sync_upload_sessions
          ADD CONSTRAINT fk_sync_upload_sessions_api_token
          FOREIGN KEY (tenant_id, api_token_id)
          REFERENCES api_tokens(tenant_id, id)
          ON DELETE SET NULL (api_token_id);
      END IF;
    END
    $$;
  `.execute(db);

  await sql`ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY`.execute(db);
  await sql`ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY`.execute(db);
  await sql`DROP POLICY IF EXISTS tenant_isolation_api_tokens ON api_tokens`.execute(db);
  await sql`
    CREATE POLICY tenant_isolation_api_tokens ON api_tokens
      USING (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
      )
      WITH CHECK (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
      )
  `.execute(db);

  // Exact-match credential hash lookup for pre-tenant Bearer API token authentication.
  // Never trusts client-supplied X-Tenant-Id headers.
  await sql`
    CREATE OR REPLACE FUNCTION public.lookup_api_token_by_hash(p_token_hash TEXT)
    RETURNS TABLE (
      id TEXT,
      tenant_id TEXT,
      user_id TEXT
    )
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
      SELECT t.id, t.tenant_id, t.user_id
        FROM public.api_tokens t
       WHERE t.token_hash = p_token_hash
         AND t.revoked_at IS NULL
         AND t.expires_at > now()
       LIMIT 1;
    $$
  `.execute(db);

  await sql`REVOKE ALL ON FUNCTION public.lookup_api_token_by_hash(TEXT) FROM PUBLIC`.execute(db);

  await sql`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'files_auth_lookup_owner') THEN
        EXECUTE 'GRANT SELECT ON TABLE public.api_tokens TO files_auth_lookup_owner';
        EXECUTE 'ALTER FUNCTION public.lookup_api_token_by_hash(TEXT) OWNER TO files_auth_lookup_owner';
      END IF;
    END
    $$;
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`
    ALTER TABLE sync_upload_sessions
      DROP CONSTRAINT IF EXISTS fk_sync_upload_sessions_api_token
  `.execute(db);
  await sql`
    ALTER TABLE sync_upload_sessions
      DROP COLUMN IF EXISTS api_token_id
  `.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.lookup_api_token_by_hash(TEXT)`.execute(db);
  await sql`DROP TABLE IF EXISTS api_tokens CASCADE`.execute(db);
}
