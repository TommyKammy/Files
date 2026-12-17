import { sql, type Kysely } from 'kysely';

const TENANT_TABLES = [
  'tenant_policies',
  'users',
  'groups',
  'group_members',
  'folders',
  'folder_closures',
  'files',
  'permissions',
  'audit_logs',
  'outbox_events',
  'operation_idempotency',
] as const;

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`
    CREATE TABLE tenants (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      storage_quota_bytes BIGINT NOT NULL DEFAULT 109951162777600 CHECK (storage_quota_bytes >= 0),
      authz_epoch BIGINT NOT NULL DEFAULT 1 CHECK (authz_epoch >= 1),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE TABLE tenant_policies (
      tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      advanced_roles_enabled BOOLEAN NOT NULL DEFAULT false,
      enforce_company_only_links BOOLEAN NOT NULL DEFAULT false,
      require_watermark_confidential BOOLEAN NOT NULL DEFAULT true,
      max_link_expiration_days INTEGER NOT NULL DEFAULT 30 CHECK (max_link_expiration_days >= 1 AND max_link_expiration_days <= 3650),
      trash_retention_days INTEGER NOT NULL DEFAULT 30 CHECK (trash_retention_days >= 1 AND trash_retention_days <= 365),
      updated_by TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('sys_admin', 'sec_admin', 'member')),
      user_type TEXT NOT NULL DEFAULT 'member' CHECK (user_type IN ('member', 'guest')),
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
      permission_epoch BIGINT NOT NULL DEFAULT 1 CHECK (permission_epoch >= 1),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      UNIQUE (tenant_id, email)
    )
  `.execute(db);

  await sql`
    CREATE TABLE groups (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      UNIQUE (tenant_id, name)
    )
  `.execute(db);

  await sql`
    CREATE TABLE group_members (
      tenant_id TEXT NOT NULL,
      group_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, group_id, user_id),
      FOREIGN KEY (tenant_id, group_id) REFERENCES groups(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_group_members_user ON group_members (tenant_id, user_id, group_id)
  `.execute(db);

  await sql`
    CREATE TABLE folders (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      parent_id TEXT,
      name TEXT NOT NULL,
      depth INTEGER NOT NULL CHECK (depth >= 0 AND depth <= 20),
      version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
      is_pinned BOOLEAN NOT NULL DEFAULT false,
      classification TEXT NOT NULL DEFAULT 'unset' CHECK (classification IN ('unset', 'confidential', 'internal', 'public')),
      created_by TEXT NOT NULL,
      deleted_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, parent_id) REFERENCES folders(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE UNIQUE INDEX uq_folders_active_name
      ON folders (tenant_id, COALESCE(parent_id, '__ROOT__'), lower(name))
      WHERE deleted_at IS NULL
  `.execute(db);

  await sql`
    CREATE INDEX idx_folders_keyset
      ON folders (tenant_id, parent_id, is_pinned DESC, lower(name) ASC, id ASC)
      WHERE deleted_at IS NULL
  `.execute(db);

  await sql`
    CREATE TABLE folder_closures (
      tenant_id TEXT NOT NULL,
      ancestor_id TEXT NOT NULL,
      descendant_id TEXT NOT NULL,
      depth INTEGER NOT NULL CHECK (depth >= 0 AND depth <= 20),
      PRIMARY KEY (tenant_id, ancestor_id, descendant_id),
      FOREIGN KEY (tenant_id, ancestor_id) REFERENCES folders(tenant_id, id) ON DELETE CASCADE,
      FOREIGN KEY (tenant_id, descendant_id) REFERENCES folders(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_folder_closures_desc
      ON folder_closures (tenant_id, descendant_id, ancestor_id)
  `.execute(db);

  await sql`
    CREATE TABLE files (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      folder_id TEXT,
      name TEXT NOT NULL,
      extension TEXT,
      mime_type TEXT NOT NULL,
      size_bytes BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
      upload_state TEXT NOT NULL DEFAULT 'active' CHECK (upload_state IN ('pending', 'active', 'failed')),
      classification TEXT NOT NULL DEFAULT 'unset' CHECK (classification IN ('unset', 'confidential', 'internal', 'public')),
      current_version_id TEXT,
      version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
      created_by TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      deleted_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, id),
      FOREIGN KEY (tenant_id, folder_id) REFERENCES folders(tenant_id, id) ON DELETE CASCADE
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_files_keyset
      ON files (tenant_id, folder_id, lower(name) ASC, id ASC)
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  await sql`
    CREATE INDEX idx_files_name_tsv
      ON files USING GIN (to_tsvector('simple', coalesce(name, '')))
      WHERE deleted_at IS NULL AND upload_state = 'active'
  `.execute(db);

  await sql`
    CREATE TABLE permissions (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      target_type TEXT NOT NULL CHECK (target_type IN ('folder', 'file')),
      target_id TEXT NOT NULL,
      grantee_type TEXT NOT NULL CHECK (grantee_type IN ('user', 'group')),
      grantee_id TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('owner', 'co_owner', 'editor', 'viewer_uploader', 'previewer_uploader', 'viewer', 'previewer', 'uploader')),
      granted_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, target_type, target_id, grantee_type, grantee_id),
      CHECK (
        NOT (
          target_type = 'file'
          AND role IN ('uploader', 'viewer_uploader', 'previewer_uploader')
        )
      )
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_permissions_grantee
      ON permissions (tenant_id, grantee_type, grantee_id, target_type, target_id)
  `.execute(db);

  await sql`
    CREATE INDEX idx_permissions_target
      ON permissions (tenant_id, target_type, target_id)
  `.execute(db);

  await sql`
    CREATE TABLE audit_logs (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT,
      actor_id TEXT,
      actor_email TEXT,
      actor_ip TEXT,
      action TEXT NOT NULL,
      target_type TEXT,
      target_id TEXT,
      status TEXT NOT NULL DEFAULT 'allowed' CHECK (status IN ('allowed', 'blocked', 'failed')),
      metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_audit_logs_tenant_time
      ON audit_logs (tenant_id, created_at DESC, id DESC)
  `.execute(db);

  await sql`
    CREATE TABLE outbox_events (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      operation_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      sink TEXT NOT NULL,
      payload_json JSONB NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'delivered', 'dead_letter')),
      attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
      max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
      lease_token TEXT,
      lease_expires_at TIMESTAMPTZ,
      available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_error TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      delivered_at TIMESTAMPTZ,
      UNIQUE (tenant_id, operation_id, sink)
    )
  `.execute(db);

  await sql`
    CREATE INDEX idx_outbox_pending
      ON outbox_events (tenant_id, status, available_at, created_at)
      WHERE status IN ('pending', 'processing')
  `.execute(db);

  await sql`
    CREATE TABLE operation_idempotency (
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      idempotency_key TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      operation_id TEXT NOT NULL,
      action TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      result_json JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (tenant_id, idempotency_key)
    )
  `.execute(db);

  // Strict fail-closed Row-Level Security on every table (including FORCE ROW LEVEL SECURITY).
  await sql`ALTER TABLE tenants ENABLE ROW LEVEL SECURITY`.execute(db);
  await sql`ALTER TABLE tenants FORCE ROW LEVEL SECURITY`.execute(db);
  await sql`
    CREATE POLICY tenant_isolation_tenants ON tenants
      USING (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND id = current_setting('app.tenant_id', true)
      )
      WITH CHECK (
        NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND id = current_setting('app.tenant_id', true)
      )
  `.execute(db);

  for (const table of TENANT_TABLES) {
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
    'operation_idempotency',
    'outbox_events',
    'audit_logs',
    'permissions',
    'files',
    'folder_closures',
    'folders',
    'group_members',
    'groups',
    'users',
    'tenant_policies',
    'tenants',
  ];
  for (const table of dropOrder) {
    await sql.raw(`DROP TABLE IF EXISTS ${table} CASCADE`).execute(db);
  }
}
