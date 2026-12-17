import { sql, type Kysely } from 'kysely';

const TIMELINE_TENANT_TABLES = [
  'timeline_scopes',
  'timeline_entries',
  'timeline_source_dedup',
  'timeline_submissions',
  'timeline_cursors',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE timeline_scopes (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
      item_id TEXT NOT NULL,
      next_seq BIGINT NOT NULL DEFAULT 1 CHECK (next_seq >= 1),
      projection_epoch BIGINT NOT NULL DEFAULT 1 CHECK (projection_epoch >= 1),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, item_type, item_id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE timeline_entries (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
      item_id TEXT NOT NULL,
      seq BIGINT NOT NULL CHECK (seq >= 1),
      projection_version INTEGER NOT NULL DEFAULT 1 CHECK (projection_version >= 1),
      family TEXT NOT NULL CHECK (family IN ('comment', 'change', 'activity')),
      event_type TEXT NOT NULL,
      audience TEXT NOT NULL CHECK (audience IN ('participants', 'internal')),
      content_state TEXT NOT NULL CHECK (content_state IN ('visible', 'redacted', 'deleted')),
      actor_kind TEXT NOT NULL CHECK (actor_kind IN ('user', 'service', 'system')),
      actor_id TEXT,
      actor_label TEXT NOT NULL,
      summary TEXT NOT NULL,
      body_text TEXT,
      changes_json JSONB,
      source_name TEXT NOT NULL,
      source_event_id TEXT,
      recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      occurred_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, item_type, item_id, seq)
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_timeline_entries_scope_seq
      ON timeline_entries (tenant_id, item_type, item_id, seq DESC)
  `.execute(db);

  await sql`
    CREATE INDEX idx_timeline_entries_scope_type_seq
      ON timeline_entries (tenant_id, item_type, item_id, event_type, seq DESC)
  `.execute(db);

  await sql`
    CREATE TABLE timeline_source_dedup (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
      item_id TEXT NOT NULL,
      source_name TEXT NOT NULL,
      source_event_id TEXT NOT NULL,
      entry_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, item_type, item_id, source_name, source_event_id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE timeline_submissions (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      actor_id TEXT NOT NULL,
      submission_id TEXT NOT NULL,
      item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
      item_id TEXT NOT NULL,
      audience TEXT NOT NULL CHECK (audience IN ('participants', 'internal')),
      body_format TEXT NOT NULL DEFAULT 'plain' CHECK (body_format = 'plain'),
      payload_hash TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('committed', 'pending', 'rejected')),
      entry_id TEXT,
      committed_at TIMESTAMPTZ,
      rejection_code TEXT,
      rejection_message TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, actor_id, submission_id)
    )
  `.execute(db);

  await sql`
    CREATE TABLE timeline_cursors (
      token TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      viewer_id TEXT NOT NULL,
      item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
      item_id TEXT NOT NULL,
      filter_hash TEXT NOT NULL,
      view_id TEXT NOT NULL,
      access_version TEXT NOT NULL,
      upper_seq BIGINT NOT NULL CHECK (upper_seq >= 0),
      last_seq BIGINT NOT NULL CHECK (last_seq >= 1),
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_timeline_cursors_expires
      ON timeline_cursors (tenant_id, expires_at)
  `.execute(db);

  for (const table of TIMELINE_TENANT_TABLES) {
    await sql.raw(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`).execute(db);
    await sql.raw(`ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`).execute(db);
    await sql
      .raw(
        `CREATE POLICY tenant_isolation_${table} ON ${table}
          USING (
            NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
            AND tenant_id = current_setting('app.tenant_id', true)
          )
          WITH CHECK (
            NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
            AND tenant_id = current_setting('app.tenant_id', true)
          )`
      )
      .execute(db);
  }
}

export async function down(db: Kysely<unknown>): Promise<void> {
  const dropOrder = [
    'timeline_cursors',
    'timeline_submissions',
    'timeline_source_dedup',
    'timeline_entries',
    'timeline_scopes',
  ];
  for (const table of dropOrder) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
