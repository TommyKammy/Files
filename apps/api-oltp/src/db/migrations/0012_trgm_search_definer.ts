import { sql, type Kysely } from 'kysely';

/**
 * Migration 0012: Tenant-pinned SECURITY DEFINER trigram candidate lookups (`AC-25`).
 *
 * In PostgreSQL 18, `texticlike` (`ILIKE`) and `textlike` (`LIKE`) are not marked
 * `LEAKPROOF`, so `FORCE ROW LEVEL SECURITY` blocks pushing `ILIKE` into GIN trigram
 * indexes under a `NOBYPASSRLS` runtime role.
 *
 * Mirroring `files_outbox_backlog_owner` (0004) and `files_auth_lookup_owner` (0010),
 * `migrate.ts` assigns ownership of these two fail-closed functions to a dedicated
 * `NOLOGIN NOSUPERUSER BYPASSRLS` role (`files_search_index_owner`) holding only
 * column-level `SELECT` on `(id, tenant_id, name, deleted_at[, upload_state])`.
 *
 * Outer queries MUST still enforce `FORCE RLS`, the full `queryFilter`, and
 * Closure Table 8-role ACL (`AC-09` equivalence preserved).
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`CREATE EXTENSION IF NOT EXISTS pg_trgm`.execute(db);
  await sql`CREATE EXTENSION IF NOT EXISTS btree_gin`.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_files_tenant_name_trgm
      ON files USING GIN (tenant_id, name gin_trgm_ops)
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_folders_tenant_name_trgm
      ON folders USING GIN (tenant_id, name gin_trgm_ops)
      WHERE deleted_at IS NULL
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.search_tenant_file_ids_trgm(
      p_term TEXT,
      p_limit INTEGER DEFAULT 5001
    )
    RETURNS TABLE (file_id TEXT)
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
    DECLARE
      v_tenant TEXT := NULLIF(pg_catalog.current_setting('app.tenant_id', true), '');
      v_trimmed TEXT;
      v_escaped TEXT;
      v_pattern TEXT;
      v_limit INTEGER;
    BEGIN
      IF v_tenant IS NULL OR p_term IS NULL THEN
        RETURN;
      END IF;
      v_trimmed := pg_catalog.btrim(p_term);
      IF pg_catalog.char_length(v_trimmed) < 3 THEN
        RETURN;
      END IF;
      v_limit := LEAST(GREATEST(COALESCE(p_limit, 5001), 1), 10000);
      v_escaped := pg_catalog.replace(v_trimmed, pg_catalog.chr(92), pg_catalog.chr(92) || pg_catalog.chr(92));
      v_escaped := pg_catalog.replace(v_escaped, '%', pg_catalog.chr(92) || '%');
      v_escaped := pg_catalog.replace(v_escaped, '_', pg_catalog.chr(92) || '_');
      v_pattern := '%' || v_escaped || '%';
      RETURN QUERY
        SELECT fl.id
          FROM public.files fl
         WHERE fl.tenant_id = v_tenant
           AND fl.deleted_at IS NULL
           AND fl.upload_state = 'active'
           AND fl.name ILIKE v_pattern
         LIMIT v_limit;
    END;
    $$
  `.execute(db);

  await sql`
    REVOKE ALL ON FUNCTION public.search_tenant_file_ids_trgm(TEXT, INTEGER) FROM PUBLIC
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.search_tenant_folder_ids_trgm(
      p_term TEXT,
      p_limit INTEGER DEFAULT 5001
    )
    RETURNS TABLE (folder_id TEXT)
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, public
    AS $$
    DECLARE
      v_tenant TEXT := NULLIF(pg_catalog.current_setting('app.tenant_id', true), '');
      v_trimmed TEXT;
      v_escaped TEXT;
      v_pattern TEXT;
      v_limit INTEGER;
    BEGIN
      IF v_tenant IS NULL OR p_term IS NULL THEN
        RETURN;
      END IF;
      v_trimmed := pg_catalog.btrim(p_term);
      IF pg_catalog.char_length(v_trimmed) < 3 THEN
        RETURN;
      END IF;
      v_limit := LEAST(GREATEST(COALESCE(p_limit, 5001), 1), 10000);
      v_escaped := pg_catalog.replace(v_trimmed, pg_catalog.chr(92), pg_catalog.chr(92) || pg_catalog.chr(92));
      v_escaped := pg_catalog.replace(v_escaped, '%', pg_catalog.chr(92) || '%');
      v_escaped := pg_catalog.replace(v_escaped, '_', pg_catalog.chr(92) || '_');
      v_pattern := '%' || v_escaped || '%';
      RETURN QUERY
        SELECT f.id
          FROM public.folders f
         WHERE f.tenant_id = v_tenant
           AND f.deleted_at IS NULL
           AND f.name ILIKE v_pattern
         LIMIT v_limit;
    END;
    $$
  `.execute(db);

  await sql`
    REVOKE ALL ON FUNCTION public.search_tenant_folder_ids_trgm(TEXT, INTEGER) FROM PUBLIC
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP FUNCTION IF EXISTS public.search_tenant_folder_ids_trgm(TEXT, INTEGER)`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.search_tenant_file_ids_trgm(TEXT, INTEGER)`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_folders_tenant_name_trgm`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_files_tenant_name_trgm`.execute(db);
}
