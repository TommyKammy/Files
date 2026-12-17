-- TimelineKit user-facing item timeline projections (`OBS-01` separation from audit_logs).

CREATE TABLE IF NOT EXISTS item_timeline_scopes (
  tenant_id TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
  item_id TEXT NOT NULL,
  next_seq INTEGER NOT NULL DEFAULT 1 CHECK (next_seq >= 1),
  projection_epoch INTEGER NOT NULL DEFAULT 1 CHECK (projection_epoch >= 1),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, item_type, item_id)
);

CREATE TABLE IF NOT EXISTS item_timeline_entries (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
  item_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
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
  changes_json TEXT,
  metadata_json TEXT,
  source_name TEXT NOT NULL,
  source_event_id TEXT,
  recorded_at TEXT NOT NULL,
  occurred_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, item_type, item_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_item_timeline_entries_scope_seq
  ON item_timeline_entries (tenant_id, item_type, item_id, seq DESC);

CREATE INDEX IF NOT EXISTS idx_item_timeline_entries_scope_type_seq
  ON item_timeline_entries (tenant_id, item_type, item_id, event_type, seq DESC);

CREATE TABLE IF NOT EXISTS item_timeline_source_dedup (
  tenant_id TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
  item_id TEXT NOT NULL,
  source_name TEXT NOT NULL,
  source_event_id TEXT NOT NULL,
  entry_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, item_type, item_id, source_name, source_event_id)
);

CREATE TABLE IF NOT EXISTS item_timeline_submissions (
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  submission_id TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
  item_id TEXT NOT NULL,
  audience TEXT NOT NULL CHECK (audience IN ('participants', 'internal')),
  body_format TEXT NOT NULL DEFAULT 'plain' CHECK (body_format = 'plain'),
  payload_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('committed', 'pending', 'rejected')),
  entry_id TEXT,
  committed_at TEXT,
  rejection_code TEXT,
  rejection_message TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (tenant_id, actor_id, submission_id)
);

CREATE TABLE IF NOT EXISTS item_timeline_cursors (
  token TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  viewer_id TEXT NOT NULL,
  item_type TEXT NOT NULL CHECK (item_type IN ('file', 'folder')),
  item_id TEXT NOT NULL,
  filter_hash TEXT NOT NULL,
  view_id TEXT NOT NULL,
  access_version TEXT NOT NULL,
  upper_seq INTEGER NOT NULL CHECK (upper_seq >= 0),
  last_seq INTEGER NOT NULL CHECK (last_seq >= 1),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_item_timeline_cursors_expires
  ON item_timeline_cursors (tenant_id, expires_at);
