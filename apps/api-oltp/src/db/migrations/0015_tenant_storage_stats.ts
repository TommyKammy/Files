import { sql, type Kysely } from 'kysely';

const TABLE = 'tenant_storage_stats';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE IF NOT EXISTS tenant_storage_stats (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      classification TEXT NOT NULL
        CHECK (classification IN ('unset', 'confidential', 'internal', 'public')),
      active_file_count BIGINT NOT NULL DEFAULT 0 CHECK (active_file_count >= 0),
      active_bytes BIGINT NOT NULL DEFAULT 0 CHECK (active_bytes >= 0),
      trashed_file_count BIGINT NOT NULL DEFAULT 0 CHECK (trashed_file_count >= 0),
      trashed_bytes BIGINT NOT NULL DEFAULT 0 CHECK (trashed_bytes >= 0),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, classification)
    )
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.apply_tenant_storage_stats_delta(
      p_tenant_id TEXT,
      p_classification TEXT,
      p_active_files BIGINT,
      p_active_bytes BIGINT,
      p_trashed_files BIGINT,
      p_trashed_bytes BIGINT
    )
    RETURNS void
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    BEGIN
      IF p_active_files = 0 AND p_active_bytes = 0 AND p_trashed_files = 0 AND p_trashed_bytes = 0 THEN
        RETURN;
      END IF;
      IF NOT EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = p_tenant_id) THEN
        RETURN;
      END IF;

      UPDATE public.tenant_storage_stats s
         SET active_file_count = GREATEST(s.active_file_count + p_active_files, 0),
             active_bytes = GREATEST(s.active_bytes + p_active_bytes, 0),
             trashed_file_count = GREATEST(s.trashed_file_count + p_trashed_files, 0),
             trashed_bytes = GREATEST(s.trashed_bytes + p_trashed_bytes, 0),
             updated_at = now()
       WHERE s.tenant_id = p_tenant_id
         AND s.classification = p_classification;

      IF NOT FOUND AND (p_active_files > 0 OR p_active_bytes > 0 OR p_trashed_files > 0 OR p_trashed_bytes > 0) THEN
        INSERT INTO public.tenant_storage_stats (
          tenant_id,
          classification,
          active_file_count,
          active_bytes,
          trashed_file_count,
          trashed_bytes,
          updated_at
        )
        VALUES (
          p_tenant_id,
          p_classification,
          GREATEST(p_active_files, 0),
          GREATEST(p_active_bytes, 0),
          GREATEST(p_trashed_files, 0),
          GREATEST(p_trashed_bytes, 0),
          now()
        )
        ON CONFLICT (tenant_id, classification)
        DO UPDATE SET
          active_file_count = GREATEST(tenant_storage_stats.active_file_count + p_active_files, 0),
          active_bytes = GREATEST(tenant_storage_stats.active_bytes + p_active_bytes, 0),
          trashed_file_count = GREATEST(tenant_storage_stats.trashed_file_count + p_trashed_files, 0),
          trashed_bytes = GREATEST(tenant_storage_stats.trashed_bytes + p_trashed_bytes, 0),
          updated_at = now();
      END IF;
    END;
    $$;
  `.execute(db);

  // Shared/exclusive advisory lock protocol (C-1 / C-2):
  // - `files` triggers take `pg_advisory_xact_lock_shared('tenant_storage_stats:' || tenant_id)`
  //   so ordinary concurrent file writes do not block each other.
  // - `sync_tenant_storage_stats_folders_update()` (when `deleted_at` flips) and
  //   `reconcileTenantStorageStatsInTx()` take the matching exclusive `pg_advisory_xact_lock`,
  //   ensuring fresh READ COMMITTED snapshots and eliminating MVCC write skew / lost updates.
  await sql`
    CREATE OR REPLACE FUNCTION public.sync_tenant_storage_stats_files_insert()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    DECLARE
      rec RECORD;
    BEGIN
      PERFORM pg_advisory_xact_lock_shared(
        hashtextextended('tenant_storage_stats:' || t.tenant_id, 0)
      )
      FROM (
        SELECT DISTINCT nr.tenant_id
          FROM new_rows nr
         WHERE nr.upload_state = 'active'
         ORDER BY nr.tenant_id ASC
      ) t;

      FOR rec IN
        WITH affected_tenants AS (
          SELECT DISTINCT nr.tenant_id
            FROM new_rows nr
           WHERE nr.upload_state = 'active'
        ),
        tenants_with_deleted_folders AS (
          SELECT DISTINCT f.tenant_id
            FROM public.folders f
            JOIN affected_tenants at
              ON at.tenant_id = f.tenant_id
           WHERE f.deleted_at IS NOT NULL
        ),
        classified AS (
          SELECT
            nr.tenant_id,
            nr.classification,
            nr.size_bytes,
            (
              nr.deleted_at IS NOT NULL
              OR (
                nr.folder_id IS NOT NULL
                AND nr.tenant_id IN (SELECT twdf.tenant_id FROM tenants_with_deleted_folders twdf)
                AND EXISTS (
                  SELECT 1
                    FROM public.folder_closures fc
                    JOIN public.folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = nr.tenant_id
                     AND fc.descendant_id = nr.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
            ) AS is_trashed
          FROM new_rows nr
          WHERE nr.upload_state = 'active'
        )
        SELECT
          tenant_id,
          classification,
          COALESCE(COUNT(*) FILTER (WHERE NOT is_trashed), 0)::bigint AS active_files,
          COALESCE(SUM(size_bytes) FILTER (WHERE NOT is_trashed), 0)::bigint AS active_bytes,
          COALESCE(COUNT(*) FILTER (WHERE is_trashed), 0)::bigint AS trashed_files,
          COALESCE(SUM(size_bytes) FILTER (WHERE is_trashed), 0)::bigint AS trashed_bytes
        FROM classified
        GROUP BY tenant_id, classification
        ORDER BY tenant_id ASC, classification ASC
      LOOP
        PERFORM public.apply_tenant_storage_stats_delta(
          rec.tenant_id,
          rec.classification,
          rec.active_files,
          rec.active_bytes,
          rec.trashed_files,
          rec.trashed_bytes
        );
      END LOOP;
      RETURN NULL;
    END;
    $$;
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.sync_tenant_storage_stats_files_update()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    DECLARE
      rec RECORD;
    BEGIN
      -- Acquire shared advisory lock ONLY for tenants with stats-relevant changes so
      -- metadata-only renames/version bumps take zero locks on tenant_storage_stats.
      PERFORM pg_advisory_xact_lock_shared(
        hashtextextended('tenant_storage_stats:' || t.tenant_id, 0)
      )
      FROM (
        SELECT DISTINCT tenant_id
          FROM (
            SELECT o.tenant_id AS tenant_id
              FROM old_rows o
              FULL OUTER JOIN new_rows n
                ON o.tenant_id = n.tenant_id
               AND o.id = n.id
             WHERE o.tenant_id IS NOT NULL
               AND o.upload_state = 'active'
               AND NOT (
                 o.id IS NOT NULL
                 AND n.id IS NOT NULL
                 AND o.upload_state = n.upload_state
                 AND (o.deleted_at IS NULL) = (n.deleted_at IS NULL)
                 AND o.classification = n.classification
                 AND o.size_bytes = n.size_bytes
                 AND o.folder_id IS NOT DISTINCT FROM n.folder_id
               )
            UNION
            SELECT n.tenant_id AS tenant_id
              FROM old_rows o
              FULL OUTER JOIN new_rows n
                ON o.tenant_id = n.tenant_id
               AND o.id = n.id
             WHERE n.tenant_id IS NOT NULL
               AND n.upload_state = 'active'
               AND NOT (
                 o.id IS NOT NULL
                 AND n.id IS NOT NULL
                 AND o.upload_state = n.upload_state
                 AND (o.deleted_at IS NULL) = (n.deleted_at IS NULL)
                 AND o.classification = n.classification
                 AND o.size_bytes = n.size_bytes
                 AND o.folder_id IS NOT DISTINCT FROM n.folder_id
               )
          ) chg
         ORDER BY tenant_id ASC
      ) t;

      FOR rec IN
        WITH changed_pairs AS (
          SELECT
            o.tenant_id AS old_tenant_id,
            o.folder_id AS old_folder_id,
            o.classification AS old_classification,
            o.size_bytes AS old_size_bytes,
            o.upload_state AS old_upload_state,
            o.deleted_at AS old_deleted_at,
            n.tenant_id AS new_tenant_id,
            n.folder_id AS new_folder_id,
            n.classification AS new_classification,
            n.size_bytes AS new_size_bytes,
            n.upload_state AS new_upload_state,
            n.deleted_at AS new_deleted_at
          FROM old_rows o
          FULL OUTER JOIN new_rows n
            ON o.tenant_id = n.tenant_id
           AND o.id = n.id
          WHERE NOT (
            o.id IS NOT NULL
            AND n.id IS NOT NULL
            AND o.upload_state = n.upload_state
            AND (o.deleted_at IS NULL) = (n.deleted_at IS NULL)
            AND o.classification = n.classification
            AND o.size_bytes = n.size_bytes
            AND o.folder_id IS NOT DISTINCT FROM n.folder_id
          )
        ),
        affected_tenants AS (
          SELECT DISTINCT cp.old_tenant_id AS tenant_id
            FROM changed_pairs cp
           WHERE cp.old_tenant_id IS NOT NULL AND cp.old_upload_state = 'active'
          UNION
          SELECT DISTINCT cp.new_tenant_id AS tenant_id
            FROM changed_pairs cp
           WHERE cp.new_tenant_id IS NOT NULL AND cp.new_upload_state = 'active'
        ),
        tenants_with_deleted_folders AS (
          SELECT DISTINCT f.tenant_id
            FROM public.folders f
            JOIN affected_tenants at
              ON at.tenant_id = f.tenant_id
           WHERE f.deleted_at IS NOT NULL
        ),
        classified_changes AS (
          SELECT
            cp.*,
            (
              cp.old_deleted_at IS NOT NULL
              OR (
                cp.old_folder_id IS NOT NULL
                AND cp.old_tenant_id IN (SELECT twdf.tenant_id FROM tenants_with_deleted_folders twdf)
                AND EXISTS (
                  SELECT 1
                    FROM public.folder_closures fc
                    JOIN public.folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = cp.old_tenant_id
                     AND fc.descendant_id = cp.old_folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
            ) AS old_is_trashed,
            (
              cp.new_deleted_at IS NOT NULL
              OR (
                cp.new_folder_id IS NOT NULL
                AND cp.new_tenant_id IN (SELECT twdf.tenant_id FROM tenants_with_deleted_folders twdf)
                AND EXISTS (
                  SELECT 1
                    FROM public.folder_closures fc
                    JOIN public.folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = cp.new_tenant_id
                     AND fc.descendant_id = cp.new_folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
            ) AS new_is_trashed
          FROM changed_pairs cp
        ),
        deltas AS (
          SELECT
            cc.old_tenant_id AS tenant_id,
            cc.old_classification AS classification,
            CASE WHEN NOT cc.old_is_trashed THEN -1::bigint ELSE 0::bigint END AS active_files,
            CASE WHEN NOT cc.old_is_trashed THEN -cc.old_size_bytes::bigint ELSE 0::bigint END AS active_bytes,
            CASE WHEN cc.old_is_trashed THEN -1::bigint ELSE 0::bigint END AS trashed_files,
            CASE WHEN cc.old_is_trashed THEN -cc.old_size_bytes::bigint ELSE 0::bigint END AS trashed_bytes
          FROM classified_changes cc
          WHERE cc.old_tenant_id IS NOT NULL
            AND cc.old_upload_state = 'active'
          UNION ALL
          SELECT
            cc.new_tenant_id AS tenant_id,
            cc.new_classification AS classification,
            CASE WHEN NOT cc.new_is_trashed THEN 1::bigint ELSE 0::bigint END AS active_files,
            CASE WHEN NOT cc.new_is_trashed THEN cc.new_size_bytes::bigint ELSE 0::bigint END AS active_bytes,
            CASE WHEN cc.new_is_trashed THEN 1::bigint ELSE 0::bigint END AS trashed_files,
            CASE WHEN cc.new_is_trashed THEN cc.new_size_bytes::bigint ELSE 0::bigint END AS trashed_bytes
          FROM classified_changes cc
          WHERE cc.new_tenant_id IS NOT NULL
            AND cc.new_upload_state = 'active'
        )
        SELECT
          tenant_id,
          classification,
          SUM(active_files)::bigint AS active_files,
          SUM(active_bytes)::bigint AS active_bytes,
          SUM(trashed_files)::bigint AS trashed_files,
          SUM(trashed_bytes)::bigint AS trashed_bytes
        FROM deltas
        GROUP BY tenant_id, classification
        HAVING SUM(active_files) <> 0
            OR SUM(active_bytes) <> 0
            OR SUM(trashed_files) <> 0
            OR SUM(trashed_bytes) <> 0
        ORDER BY tenant_id ASC, classification ASC
      LOOP
        PERFORM public.apply_tenant_storage_stats_delta(
          rec.tenant_id,
          rec.classification,
          rec.active_files,
          rec.active_bytes,
          rec.trashed_files,
          rec.trashed_bytes
        );
      END LOOP;
      RETURN NULL;
    END;
    $$;
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.sync_tenant_storage_stats_files_delete()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    DECLARE
      rec RECORD;
    BEGIN
      PERFORM pg_advisory_xact_lock_shared(
        hashtextextended('tenant_storage_stats:' || t.tenant_id, 0)
      )
      FROM (
        SELECT DISTINCT o.tenant_id
          FROM old_rows o
         WHERE o.upload_state = 'active'
           AND EXISTS (SELECT 1 FROM public.tenants tn WHERE tn.id = o.tenant_id)
         ORDER BY o.tenant_id ASC
      ) t;

      FOR rec IN
        WITH affected_tenants AS (
          SELECT DISTINCT o.tenant_id
            FROM old_rows o
           WHERE o.upload_state = 'active'
             AND EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = o.tenant_id)
        ),
        tenants_with_deleted_folders AS (
          SELECT DISTINCT f.tenant_id
            FROM public.folders f
            JOIN affected_tenants at
              ON at.tenant_id = f.tenant_id
           WHERE f.deleted_at IS NOT NULL
        ),
        classified AS (
          SELECT
            o.tenant_id,
            o.classification,
            o.size_bytes,
            (
              o.deleted_at IS NOT NULL
              OR (
                o.folder_id IS NOT NULL
                AND o.tenant_id IN (SELECT twdf.tenant_id FROM tenants_with_deleted_folders twdf)
                AND EXISTS (
                  SELECT 1
                    FROM public.folder_closures fc
                    JOIN public.folders anc
                      ON anc.tenant_id = fc.tenant_id
                     AND anc.id = fc.ancestor_id
                   WHERE fc.tenant_id = o.tenant_id
                     AND fc.descendant_id = o.folder_id
                     AND anc.deleted_at IS NOT NULL
                )
              )
            ) AS was_trashed
          FROM old_rows o
          JOIN affected_tenants at
            ON at.tenant_id = o.tenant_id
          WHERE o.upload_state = 'active'
        )
        SELECT
          tenant_id,
          classification,
          -COALESCE(COUNT(*) FILTER (WHERE NOT was_trashed), 0)::bigint AS active_files,
          -COALESCE(SUM(size_bytes) FILTER (WHERE NOT was_trashed), 0)::bigint AS active_bytes,
          -COALESCE(COUNT(*) FILTER (WHERE was_trashed), 0)::bigint AS trashed_files,
          -COALESCE(SUM(size_bytes) FILTER (WHERE was_trashed), 0)::bigint AS trashed_bytes
        FROM classified
        GROUP BY tenant_id, classification
        ORDER BY tenant_id ASC, classification ASC
      LOOP
        PERFORM public.apply_tenant_storage_stats_delta(
          rec.tenant_id,
          rec.classification,
          rec.active_files,
          rec.active_bytes,
          rec.trashed_files,
          rec.trashed_bytes
        );
      END LOOP;
      RETURN NULL;
    END;
    $$;
  `.execute(db);

  await sql`
    CREATE OR REPLACE FUNCTION public.sync_tenant_storage_stats_folders_update()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    DECLARE
      rec RECORD;
    BEGIN
      IF NOT EXISTS (
        SELECT 1
          FROM old_folders o
          JOIN new_folders n
            ON n.tenant_id = o.tenant_id
           AND n.id = o.id
         WHERE (o.deleted_at IS NULL) IS DISTINCT FROM (n.deleted_at IS NULL)
      ) THEN
        RETURN NULL;
      END IF;

      -- Exclusive advisory lock serializes against concurrent files triggers (C-2)
      -- so our subsequent public.files scan sees a fresh committed snapshot.
      PERFORM pg_advisory_xact_lock(
        hashtextextended('tenant_storage_stats:' || t.tenant_id, 0)
      )
      FROM (
        SELECT DISTINCT o.tenant_id
          FROM old_folders o
          JOIN new_folders n
            ON n.tenant_id = o.tenant_id
           AND n.id = o.id
         WHERE (o.deleted_at IS NULL) IS DISTINCT FROM (n.deleted_at IS NULL)
         ORDER BY o.tenant_id ASC
      ) t;

      FOR rec IN
        WITH flipped AS (
          SELECT o.tenant_id, o.id
            FROM old_folders o
            JOIN new_folders n
              ON n.tenant_id = o.tenant_id
             AND n.id = o.id
           WHERE (o.deleted_at IS NULL) IS DISTINCT FROM (n.deleted_at IS NULL)
        ),
        affected_folders AS (
          SELECT DISTINCT fc_sub.tenant_id, fc_sub.descendant_id AS folder_id
            FROM flipped flp
            JOIN public.folder_closures fc_sub
              ON fc_sub.tenant_id = flp.tenant_id
             AND fc_sub.ancestor_id = flp.id
        ),
        evaluated_files AS (
          SELECT
            fl.tenant_id,
            fl.classification,
            fl.size_bytes,
            EXISTS (
              SELECT 1
                FROM public.folder_closures fc
                JOIN public.folders anc
                  ON anc.tenant_id = fc.tenant_id
                 AND anc.id = fc.ancestor_id
                LEFT JOIN old_folders of_anc
                  ON of_anc.tenant_id = anc.tenant_id
                 AND of_anc.id = anc.id
               WHERE fc.tenant_id = fl.tenant_id
                 AND fc.descendant_id = fl.folder_id
                 AND (CASE WHEN of_anc.id IS NOT NULL THEN of_anc.deleted_at ELSE anc.deleted_at END) IS NOT NULL
            ) AS was_trashed,
            EXISTS (
              SELECT 1
                FROM public.folder_closures fc
                JOIN public.folders anc
                  ON anc.tenant_id = fc.tenant_id
                 AND anc.id = fc.ancestor_id
               WHERE fc.tenant_id = fl.tenant_id
                 AND fc.descendant_id = fl.folder_id
                 AND anc.deleted_at IS NOT NULL
            ) AS is_trashed
          FROM affected_folders af
          JOIN public.files fl
            ON fl.tenant_id = af.tenant_id
           AND fl.folder_id = af.folder_id
          WHERE fl.upload_state = 'active'
            AND fl.deleted_at IS NULL
        )
        SELECT
          tenant_id,
          classification,
          SUM(CASE WHEN was_trashed AND NOT is_trashed THEN 1::bigint WHEN NOT was_trashed AND is_trashed THEN -1::bigint ELSE 0::bigint END)::bigint AS active_files,
          SUM(CASE WHEN was_trashed AND NOT is_trashed THEN size_bytes::bigint WHEN NOT was_trashed AND is_trashed THEN -size_bytes::bigint ELSE 0::bigint END)::bigint AS active_bytes,
          SUM(CASE WHEN NOT was_trashed AND is_trashed THEN 1::bigint WHEN was_trashed AND NOT is_trashed THEN -1::bigint ELSE 0::bigint END)::bigint AS trashed_files,
          SUM(CASE WHEN NOT was_trashed AND is_trashed THEN size_bytes::bigint WHEN was_trashed AND NOT is_trashed THEN -size_bytes::bigint ELSE 0::bigint END)::bigint AS trashed_bytes
        FROM evaluated_files
        WHERE was_trashed IS DISTINCT FROM is_trashed
        GROUP BY tenant_id, classification
        ORDER BY tenant_id ASC, classification ASC
      LOOP
        PERFORM public.apply_tenant_storage_stats_delta(
          rec.tenant_id,
          rec.classification,
          rec.active_files,
          rec.active_bytes,
          rec.trashed_files,
          rec.trashed_bytes
        );
      END LOOP;
      RETURN NULL;
    END;
    $$;
  `.execute(db);

  // Propagate effective trash timestamp (either direct `OLD.deleted_at` or any trashed ancestor)
  // before `ON DELETE CASCADE` removes `folder_closures` and descendant `files` (H-1).
  await sql`
    CREATE OR REPLACE FUNCTION public.propagate_folder_trash_before_delete()
    RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = public, pg_catalog
    AS $$
    DECLARE
      v_deleted_at TIMESTAMPTZ;
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM public.tenants t WHERE t.id = OLD.tenant_id) THEN
        RETURN OLD;
      END IF;

      v_deleted_at := COALESCE(
        OLD.deleted_at,
        (
          SELECT MAX(anc.deleted_at)
            FROM public.folder_closures fc
            JOIN public.folders anc
              ON anc.tenant_id = fc.tenant_id
             AND anc.id = fc.ancestor_id
           WHERE fc.tenant_id = OLD.tenant_id
             AND fc.descendant_id = OLD.id
             AND anc.deleted_at IS NOT NULL
        )
      );

      IF v_deleted_at IS NOT NULL THEN
        UPDATE public.files fl
           SET deleted_at = v_deleted_at
         WHERE fl.tenant_id = OLD.tenant_id
           AND fl.deleted_at IS NULL
           AND fl.folder_id IN (
             SELECT fc.descendant_id
               FROM public.folder_closures fc
              WHERE fc.tenant_id = OLD.tenant_id
                AND fc.ancestor_id = OLD.id
           );
      END IF;
      RETURN OLD;
    END;
    $$;
  `.execute(db);

  // Install all triggers FIRST (M-1): `CREATE TRIGGER` acquires SHARE ROW EXCLUSIVE
  // on `files` and `folders`, blocking concurrent DML while we clear & backfill below.
  await sql`DROP TRIGGER IF EXISTS trg_files_stats_insert ON files`.execute(db);
  await sql`
    CREATE TRIGGER trg_files_stats_insert
      AFTER INSERT ON files
      REFERENCING NEW TABLE AS new_rows
      FOR EACH STATEMENT
      EXECUTE FUNCTION public.sync_tenant_storage_stats_files_insert()
  `.execute(db);

  await sql`DROP TRIGGER IF EXISTS trg_files_stats_update ON files`.execute(db);
  await sql`
    CREATE TRIGGER trg_files_stats_update
      AFTER UPDATE ON files
      REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
      FOR EACH STATEMENT
      EXECUTE FUNCTION public.sync_tenant_storage_stats_files_update()
  `.execute(db);

  await sql`DROP TRIGGER IF EXISTS trg_files_stats_delete ON files`.execute(db);
  await sql`
    CREATE TRIGGER trg_files_stats_delete
      AFTER DELETE ON files
      REFERENCING OLD TABLE AS old_rows
      FOR EACH STATEMENT
      EXECUTE FUNCTION public.sync_tenant_storage_stats_files_delete()
  `.execute(db);

  await sql`DROP TRIGGER IF EXISTS trg_folders_stats_update ON folders`.execute(db);
  await sql`
    CREATE TRIGGER trg_folders_stats_update
      AFTER UPDATE ON folders
      REFERENCING OLD TABLE AS old_folders NEW TABLE AS new_folders
      FOR EACH STATEMENT
      EXECUTE FUNCTION public.sync_tenant_storage_stats_folders_update()
  `.execute(db);

  await sql`DROP TRIGGER IF EXISTS trg_folders_propagate_trash_before_delete ON folders`.execute(db);
  await sql`
    CREATE TRIGGER trg_folders_propagate_trash_before_delete
      BEFORE DELETE ON folders
      FOR EACH ROW
      EXECUTE FUNCTION public.propagate_folder_trash_before_delete()
  `.execute(db);

  // Clear stale rows (idempotent re-run safety) and backfill BEFORE enabling FORCE RLS
  // so migrator sees all tenants even when `app.tenant_id` is unset.
  await sql`DELETE FROM tenant_storage_stats`.execute(db);
  await sql`
    INSERT INTO tenant_storage_stats (
      tenant_id,
      classification,
      active_file_count,
      active_bytes,
      trashed_file_count,
      trashed_bytes,
      updated_at
    )
    SELECT
      fl.tenant_id,
      fl.classification,
      COUNT(*) FILTER (WHERE NOT fl.is_trashed)::bigint AS active_file_count,
      COALESCE(SUM(fl.size_bytes) FILTER (WHERE NOT fl.is_trashed), 0)::bigint AS active_bytes,
      COUNT(*) FILTER (WHERE fl.is_trashed)::bigint AS trashed_file_count,
      COALESCE(SUM(fl.size_bytes) FILTER (WHERE fl.is_trashed), 0)::bigint AS trashed_bytes,
      now()
    FROM (
      SELECT
        f.tenant_id,
        f.classification,
        f.size_bytes,
        (
          f.deleted_at IS NOT NULL
          OR (
            f.folder_id IS NOT NULL
            AND EXISTS (
              SELECT 1
                FROM folder_closures fc
                JOIN folders anc
                  ON anc.tenant_id = fc.tenant_id
                 AND anc.id = fc.ancestor_id
               WHERE fc.tenant_id = f.tenant_id
                 AND fc.descendant_id = f.folder_id
                 AND anc.deleted_at IS NOT NULL
            )
          )
        ) AS is_trashed
      FROM files f
      WHERE f.upload_state = 'active'
    ) fl
    GROUP BY fl.tenant_id, fl.classification
    ON CONFLICT (tenant_id, classification)
    DO UPDATE SET
      active_file_count = EXCLUDED.active_file_count,
      active_bytes = EXCLUDED.active_bytes,
      trashed_file_count = EXCLUDED.trashed_file_count,
      trashed_bytes = EXCLUDED.trashed_bytes,
      updated_at = now()
  `.execute(db);

  await sql.raw(`ALTER TABLE ${TABLE} ENABLE ROW LEVEL SECURITY`).execute(db);
  await sql.raw(`ALTER TABLE ${TABLE} FORCE ROW LEVEL SECURITY`).execute(db);
  await sql.raw(`DROP POLICY IF EXISTS tenant_isolation_${TABLE} ON ${TABLE}`).execute(db);
  await sql.raw(`
    CREATE POLICY tenant_isolation_${TABLE} ON ${TABLE}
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
  await sql`DROP TRIGGER IF EXISTS trg_folders_propagate_trash_before_delete ON folders`.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_folders_stats_update ON folders`.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_files_stats_delete ON files`.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_files_stats_update ON files`.execute(db);
  await sql`DROP TRIGGER IF EXISTS trg_files_stats_insert ON files`.execute(db);

  await sql`DROP FUNCTION IF EXISTS public.propagate_folder_trash_before_delete()`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.sync_tenant_storage_stats_folders_update()`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.sync_tenant_storage_stats_files_delete()`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.sync_tenant_storage_stats_files_update()`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.sync_tenant_storage_stats_files_insert()`.execute(db);
  await sql`DROP FUNCTION IF EXISTS public.apply_tenant_storage_stats_delta(TEXT, TEXT, BIGINT, BIGINT, BIGINT, BIGINT)`.execute(db);

  await sql.raw(`DROP TABLE IF EXISTS ${TABLE} CASCADE`).execute(db);
}
