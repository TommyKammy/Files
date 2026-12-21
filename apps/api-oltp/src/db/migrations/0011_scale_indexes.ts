import { sql, type Kysely } from 'kysely';

/**
 * Migration 0011: Scale indexes identified by the AC-25 1,000,000-file PostgreSQL 18 benchmark.
 *
 * - Additive, non-destructive indexes only (zero table/data mutations, zero RLS changes).
 * - `down()` drops only the indexes created here and preserves the shared `pg_trgm` extension.
 */
export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`CREATE EXTENSION IF NOT EXISTS pg_trgm`.execute(db);

  // Align collation with `ORDER BY lower(fl.name) COLLATE "C", fl.id COLLATE "C"` in
  // `listAndSearchAuthorizedFiles` so keyset pagination stops early at `LIMIT + 1`.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_files_keyset_c
      ON files (tenant_id, folder_id, lower(name) COLLATE "C" ASC, id COLLATE "C" ASC)
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  // Align collation with `ORDER BY lower(f.name) COLLATE "C", f.id COLLATE "C"` in
  // `listAuthorizedFolders`.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_folders_keyset_c
      ON folders (tenant_id, parent_id, lower(name) COLLATE "C" ASC, id COLLATE "C" ASC)
      WHERE deleted_at IS NULL
  `.execute(db);

  // Eliminate 30K-row Seq Scan on `folders` inside `folderHasNoDeletedAncestorSql`.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_folders_deleted
      ON folders (tenant_id, id)
      WHERE deleted_at IS NOT NULL
  `.execute(db);

  // Eliminate 1M-row Seq Scan on `is:<classification>` queries ordered by name.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_files_classification_keyset_c
      ON files (tenant_id, classification, lower(name) COLLATE "C" ASC, id COLLATE "C" ASC)
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  // Accelerate `ILIKE '%term%' ESCAPE '\'` substring search without changing search semantics.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_files_name_trgm
      ON files USING GIN (name gin_trgm_ops)
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  await sql`
    CREATE INDEX IF NOT EXISTS idx_folders_name_trgm
      ON folders USING GIN (name gin_trgm_ops)
      WHERE deleted_at IS NULL
  `.execute(db);

  // Partial index for the AI pending review queue.
  await sql`
    CREATE INDEX IF NOT EXISTS idx_ai_suggestions_pending_queue
      ON ai_classification_suggestions (tenant_id, created_at DESC, id DESC)
      WHERE status = 'pending_review'
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP INDEX IF EXISTS idx_ai_suggestions_pending_queue`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_folders_name_trgm`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_files_name_trgm`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_files_classification_keyset_c`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_folders_deleted`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_folders_keyset_c`.execute(db);
  await sql`DROP INDEX IF EXISTS idx_files_keyset_c`.execute(db);
}
