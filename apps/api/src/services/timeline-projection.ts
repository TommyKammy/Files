import {
  LIMITS,
  validateSubmissionStatus,
  validateTimelinePage,
  type Audience,
  type ChangeView,
  type SubmissionStatus,
  type TimelineEntry,
  type TimelineFilter,
  type TimelinePage,
} from '@timelinekit/core';
import type { AuthUser, ResourceRole, UserType } from '../types/api';
import type { TargetMetadata } from './authorization';
import type { ItemTargetType } from './item-target-access';

export const EDGE_MAX_COMMENT_BYTES = 8192;
const CURSOR_TTL_MS = 15 * 60 * 1000;
const PAGE_ENVELOPE_HEADROOM_BYTES = 4096;

const SENSITIVE_KEY_PATTERN =
  /ip|ua|user_?agent|token|secret|password|hash|cipher|key|auth|cookie|session/i;

export const USER_ACTIVITY_LABELS: Record<string, string> = {
  'comment.create': 'コメントを投稿',
  'comment.created': 'コメントを投稿',
  'comment.update': 'コメントを更新',
  'comment.delete': 'コメントを削除',
  'file.upload': 'ファイルをアップロード',
  'file.upload_complete': 'ファイルをアップロード',
  'file.version_upload': '新しい版をアップロード',
  'file.version_restore': '過去の版を復元',
  'file.create_office': 'Office 文書を作成',
  'file.download': 'ファイルをダウンロード',
  'file.preview': 'ファイルをプレビュー',
  'file.rename': 'ファイル名を変更',
  'file.move': 'ファイルを移動',
  'file.copy': 'ファイルを複製',
  'file.delete': 'ファイルをゴミ箱へ移動',
  'file.restore': 'ファイルを復元',
  'file.classification_update': '機密区分を変更',
  'file.classification_updated': '機密区分を変更',
  'file.lock': 'ファイルをロック',
  'file.unlock': 'ロックを解除',
  'folder.create': 'フォルダを作成',
  'folder.rename': 'フォルダ名を変更',
  'folder.update': 'フォルダを更新',
  'folder.move': 'フォルダを移動',
  'folder.copy': 'フォルダを複製',
  'folder.delete': 'フォルダをゴミ箱へ移動',
  'folder.restore': 'フォルダを復元',
  'permission.grant': 'アクセス権を付与',
  'permission.update': 'アクセス権を更新',
  'permission.revoke': 'アクセス権を削除',
  'share_link.create': '共有リンクを作成',
  'share_link.revoke': '共有リンクを無効化',
  'task.create': 'タスクを作成',
  'task.update': 'タスクを更新',
};

export interface TimelineEntryRow {
  id: string;
  tenant_id: string;
  item_type: ItemTargetType;
  item_id: string;
  seq: number;
  projection_version: number;
  family: 'comment' | 'change' | 'activity';
  event_type: string;
  audience: Audience;
  content_state: 'visible' | 'redacted' | 'deleted';
  actor_kind: 'user' | 'service' | 'system';
  actor_id: string | null;
  actor_label: string;
  summary: string;
  body_text: string | null;
  changes_json: string | null;
  metadata_json: string | null;
  source_name: string;
  source_event_id: string | null;
  recorded_at: string;
  occurred_at: string | null;
  updated_at: string;
}

export class TimelineProjectionError extends Error {
  readonly status: 400 | 403 | 404 | 409 | 422 | 500;
  readonly code: string;

  constructor(
    status: 400 | 403 | 404 | 409 | 422 | 500,
    code: string,
    message: string
  ) {
    super(message);
    this.name = 'TimelineProjectionError';
    this.status = status;
    this.code = code;
  }
}

export function toIsoUtcTimestamp(raw: string | Date): string {
  if (raw instanceof Date) {
    return raw.toISOString();
  }
  const trimmed = raw.trim();
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}

export async function sha256Hex(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomTokenBase64Url(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  let binary = '';
  for (const byte of buf) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function canUserViewInternalTimeline(
  user: Pick<AuthUser, 'role'> & { userType?: UserType },
  effectiveRole: ResourceRole | null
): boolean {
  if (user.userType === 'guest') {
    return false;
  }
  return (
    user.role === 'sys_admin' ||
    user.role === 'sec_admin' ||
    effectiveRole === 'owner' ||
    effectiveRole === 'co_owner'
  );
}

export function sanitizeUserActivityMetadata(
  raw: Record<string, unknown> | null | undefined
): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const safe: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      continue;
    }
    if (
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean' ||
      (Array.isArray(value) &&
        value.every((v) => typeof v === 'string' || typeof v === 'number'))
    ) {
      safe[key] = value;
    }
  }
  return Object.keys(safe).length > 0 ? safe : null;
}

export function parseSafeActivityMetadataJson(
  rawJson: string | null
): Record<string, unknown> | null {
  if (!rawJson) return null;
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return sanitizeUserActivityMetadata(parsed as Record<string, unknown>);
  } catch {
    return null;
  }
}

export function normalizePlainCommentBodyForTimeline(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new TimelineProjectionError(400, 'INVALID_BODY', 'Comment body must be a string');
  }
  const normalized = raw.replace(/\r\n?/g, '\n');
  if (normalized.trim().length === 0) {
    throw new TimelineProjectionError(400, 'INVALID_BODY', 'Comment body cannot be blank');
  }
  const byteLength = new TextEncoder().encode(normalized).length;
  if (byteLength > EDGE_MAX_COMMENT_BYTES || byteLength > LIMITS.plainTextBytesMax) {
    throw new TimelineProjectionError(
      400,
      'COMMENT_TOO_LARGE',
      `Comment body exceeds ${EDGE_MAX_COMMENT_BYTES} UTF-8 bytes`
    );
  }
  return normalized;
}

export async function normalizeEdgeTimelineFilter(filter?: TimelineFilter): Promise<{
  eventTypes: string[];
  filterHash: string;
}> {
  const unique = Array.from(
    new Set(
      (filter?.eventTypes ?? [])
        .map((v) => v.trim())
        .filter((v) => v.length > 0 && v.length <= LIMITS.identifierCharsMax)
    )
  ).sort();
  if (unique.length > LIMITS.filterEventTypesMax) {
    throw new TimelineProjectionError(
      400,
      'INVALID_FILTER',
      `Filter exceeds ${LIMITS.filterEventTypesMax} event types`
    );
  }
  return {
    eventTypes: unique,
    filterHash: await sha256Hex(JSON.stringify(unique)),
  };
}

async function ensureAndAllocateSeq(
  db: D1Database,
  tenantId: string,
  itemType: ItemTargetType,
  itemId: string,
  nowIso: string
): Promise<{ seq: number; projectionEpoch: number }> {
  await db
    .prepare(
      `INSERT INTO item_timeline_scopes (tenant_id, item_type, item_id, next_seq, projection_epoch, updated_at)
       VALUES (?, ?, ?, 1, 1, ?)
       ON CONFLICT (tenant_id, item_type, item_id) DO NOTHING`
    )
    .bind(tenantId, itemType, itemId, nowIso)
    .run();

  const updated = await db
    .prepare(
      `UPDATE item_timeline_scopes
          SET next_seq = next_seq + 1, updated_at = ?
        WHERE tenant_id = ? AND item_type = ? AND item_id = ?
       RETURNING next_seq - 1 AS seq, projection_epoch`
    )
    .bind(nowIso, tenantId, itemType, itemId)
    .first<{ seq: number; projection_epoch: number }>();

  return {
    seq: Number(updated?.seq ?? 1),
    projectionEpoch: Number(updated?.projection_epoch ?? 1),
  };
}

async function readScopeRevision(
  db: D1Database,
  tenantId: string,
  itemType: ItemTargetType,
  itemId: string
): Promise<{ nextSeq: number; projectionEpoch: number }> {
  const row = await db
    .prepare(
      `SELECT next_seq, projection_epoch
         FROM item_timeline_scopes
        WHERE tenant_id = ? AND item_type = ? AND item_id = ?`
    )
    .bind(tenantId, itemType, itemId)
    .first<{ next_seq: number; projection_epoch: number }>();
  return {
    nextSeq: Number(row?.next_seq ?? 1),
    projectionEpoch: Number(row?.projection_epoch ?? 1),
  };
}

export async function bumpTimelineProjectionEpoch(
  db: D1Database,
  tenantId: string,
  itemType: ItemTargetType,
  itemId: string,
  nowIso: string
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO item_timeline_scopes (tenant_id, item_type, item_id, next_seq, projection_epoch, updated_at)
       VALUES (?, ?, ?, 1, 2, ?)
       ON CONFLICT (tenant_id, item_type, item_id)
       DO UPDATE SET projection_epoch = projection_epoch + 1, updated_at = excluded.updated_at`
    )
    .bind(tenantId, itemType, itemId, nowIso)
    .run();
}

export async function recordItemTimelineActivity(
  db: D1Database,
  input: {
    tenantId: string;
    itemType: ItemTargetType;
    itemId: string;
    eventType: string;
    actorKind?: 'user' | 'service' | 'system';
    actorId?: string | null;
    actorLabel: string;
    summary: string;
    audience?: Audience;
    metadata?: Record<string, unknown> | null;
    sourceName?: string;
    sourceEventId?: string | null;
    nowIso?: string;
  }
): Promise<{ entryId: string; deduplicated: boolean }> {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const sourceName = input.sourceName ?? 'files-api';
  const candidateEntryId = crypto.randomUUID();
  const audience = input.audience ?? 'participants';
  const actorKind = input.actorKind ?? 'user';
  const actorId = input.actorId ?? null;
  const actorLabel = input.actorLabel || 'システム';
  const safeMeta = sanitizeUserActivityMetadata(input.metadata);
  const metadataJson = safeMeta ? JSON.stringify(safeMeta) : null;

  const normalizedSourceEventId =
    input.sourceEventId && input.sourceEventId.trim().length > 0
      ? input.sourceEventId.length <= LIMITS.identifierCharsMax
        ? input.sourceEventId
        : `sha256:${await sha256Hex(input.sourceEventId)}`
      : null;

  if (normalizedSourceEventId) {
    const batchResults = await db.batch([
      db
        .prepare(
          `INSERT INTO item_timeline_scopes (tenant_id, item_type, item_id, next_seq, projection_epoch, updated_at)
           VALUES (?, ?, ?, 1, 1, ?)
           ON CONFLICT (tenant_id, item_type, item_id) DO NOTHING`
        )
        .bind(input.tenantId, input.itemType, input.itemId, nowIso),
      db
        .prepare(
          `INSERT OR IGNORE INTO item_timeline_source_dedup (
             tenant_id, item_type, item_id, source_name, source_event_id, entry_id, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .bind(
          input.tenantId,
          input.itemType,
          input.itemId,
          sourceName,
          normalizedSourceEventId,
          candidateEntryId,
          nowIso
        ),
      db
        .prepare(
          `INSERT INTO item_timeline_entries (
             id, tenant_id, item_type, item_id, seq, projection_version,
             family, event_type, audience, content_state,
             actor_kind, actor_id, actor_label, summary, body_text, changes_json, metadata_json,
             source_name, source_event_id, recorded_at, occurred_at, updated_at
           )
           SELECT ?, s.tenant_id, s.item_type, s.item_id, s.next_seq, 1,
                  'activity', ?, ?, 'visible',
                  ?, ?, ?, ?, NULL, NULL, ?,
                  ?, ?, ?, NULL, ?
             FROM item_timeline_scopes s
            WHERE s.tenant_id = ?
              AND s.item_type = ?
              AND s.item_id = ?
              AND EXISTS (
                SELECT 1
                  FROM item_timeline_source_dedup d
                 WHERE d.tenant_id = ?
                   AND d.item_type = ?
                   AND d.item_id = ?
                   AND d.source_name = ?
                   AND d.source_event_id = ?
                   AND d.entry_id = ?
              )`
        )
        .bind(
          candidateEntryId,
          input.eventType,
          audience,
          actorKind,
          actorId,
          actorLabel,
          input.summary,
          metadataJson,
          sourceName,
          normalizedSourceEventId,
          nowIso,
          nowIso,
          input.tenantId,
          input.itemType,
          input.itemId,
          input.tenantId,
          input.itemType,
          input.itemId,
          sourceName,
          normalizedSourceEventId,
          candidateEntryId
        ),
      db
        .prepare(
          `UPDATE item_timeline_scopes
              SET next_seq = next_seq + 1, updated_at = ?
            WHERE tenant_id = ?
              AND item_type = ?
              AND item_id = ?
              AND EXISTS (
                SELECT 1
                  FROM item_timeline_entries e
                 WHERE e.id = ?
                   AND e.tenant_id = ?
              )`
        )
        .bind(
          nowIso,
          input.tenantId,
          input.itemType,
          input.itemId,
          candidateEntryId,
          input.tenantId
        ),
      db
        .prepare(
          `SELECT entry_id
             FROM item_timeline_source_dedup
            WHERE tenant_id = ? AND item_type = ? AND item_id = ? AND source_name = ? AND source_event_id = ?`
        )
        .bind(
          input.tenantId,
          input.itemType,
          input.itemId,
          sourceName,
          normalizedSourceEventId
        ),
    ]);

    const winnerRow = (batchResults[4]?.results?.[0] ?? null) as
      | { entry_id: string }
      | null;
    const winnerId = winnerRow?.entry_id ?? candidateEntryId;
    return {
      entryId: winnerId,
      deduplicated: winnerId !== candidateEntryId,
    };
  }

  await db.batch([
    db
      .prepare(
        `INSERT INTO item_timeline_scopes (tenant_id, item_type, item_id, next_seq, projection_epoch, updated_at)
         VALUES (?, ?, ?, 1, 1, ?)
         ON CONFLICT (tenant_id, item_type, item_id) DO NOTHING`
      )
      .bind(input.tenantId, input.itemType, input.itemId, nowIso),
    db
      .prepare(
        `INSERT INTO item_timeline_entries (
           id, tenant_id, item_type, item_id, seq, projection_version,
           family, event_type, audience, content_state,
           actor_kind, actor_id, actor_label, summary, body_text, changes_json, metadata_json,
           source_name, source_event_id, recorded_at, occurred_at, updated_at
         )
         SELECT ?, s.tenant_id, s.item_type, s.item_id, s.next_seq, 1,
                'activity', ?, ?, 'visible',
                ?, ?, ?, ?, NULL, NULL, ?,
                ?, NULL, ?, NULL, ?
           FROM item_timeline_scopes s
          WHERE s.tenant_id = ?
            AND s.item_type = ?
            AND s.item_id = ?`
      )
      .bind(
        candidateEntryId,
        input.eventType,
        audience,
        actorKind,
        actorId,
        actorLabel,
        input.summary,
        metadataJson,
        sourceName,
        nowIso,
        nowIso,
        input.tenantId,
        input.itemType,
        input.itemId
      ),
    db
      .prepare(
        `UPDATE item_timeline_scopes
            SET next_seq = next_seq + 1, updated_at = ?
          WHERE tenant_id = ? AND item_type = ? AND item_id = ?`
      )
      .bind(nowIso, input.tenantId, input.itemType, input.itemId),
  ]);

  return { entryId: candidateEntryId, deduplicated: false };
}

function rowToEdgeTimelineEntry(row: TimelineEntryRow): TimelineEntry {
  const actor =
    row.content_state === 'visible' && row.actor_id
      ? { kind: row.actor_kind, id: row.actor_id, label: row.actor_label }
      : {
          kind: row.actor_kind,
          label: row.content_state === 'visible' ? row.actor_label : '非公開',
        };

  const base = {
    schemaVersion: 1 as const,
    id: row.id,
    scope: {
      tenantId: row.tenant_id,
      subject: {
        type: row.item_type,
        id: row.item_id,
      },
    },
    projectionVersion: Number(row.projection_version),
    family: row.family,
    eventType: row.event_type,
    recordedAt: toIsoUtcTimestamp(row.recorded_at),
    ...(row.occurred_at ? { occurredAt: toIsoUtcTimestamp(row.occurred_at) } : {}),
    audience: row.audience,
    actor,
    summary:
      row.content_state === 'deleted'
        ? 'この項目は削除されました'
        : row.content_state === 'redacted'
          ? 'この項目の内容は非公開です'
          : row.summary,
    source: row.source_event_id
      ? { name: row.source_name, eventId: row.source_event_id }
      : { name: row.source_name },
  };

  if (row.content_state !== 'visible') {
    return {
      ...base,
      contentState: row.content_state,
    };
  }

  if (row.family === 'comment') {
    return {
      ...base,
      family: 'comment',
      contentState: 'visible',
      content: {
        kind: 'comment',
        body: {
          format: 'plain',
          text: row.body_text ?? '',
        },
      },
    };
  }

  if (row.family === 'change') {
    let changes: ChangeView[] = [];
    if (row.changes_json) {
      try {
        const parsed = JSON.parse(row.changes_json) as unknown;
        if (Array.isArray(parsed)) changes = parsed as ChangeView[];
      } catch {
        changes = [];
      }
    }
    return {
      ...base,
      family: 'change',
      contentState: 'visible',
      content: {
        kind: 'change',
        changes,
      },
    };
  }

  return {
    ...base,
    family: 'activity',
    contentState: 'visible',
    content: row.body_text
      ? {
          kind: 'activity',
          body: { format: 'plain', text: row.body_text },
        }
      : {
          kind: 'activity',
        },
  };
}

export async function listItemTimelineActivities(
  db: D1Database,
  user: Pick<AuthUser, 'id' | 'tenantId' | 'role'>,
  authz: TargetMetadata,
  itemType: ItemTargetType,
  itemId: string,
  limit = 50
) {
  const canViewInternal = canUserViewInternalTimeline(user, authz.effectiveRole);
  const rows = await db
    .prepare(
      `SELECT id, actor_id, actor_label, event_type, summary, content_state, metadata_json, recorded_at
         FROM item_timeline_entries
        WHERE tenant_id = ?
          AND item_type = ?
          AND item_id = ?
          AND content_state = 'visible'
          AND (audience = 'participants' OR ? = 1)
        ORDER BY seq DESC, recorded_at DESC
        LIMIT ?`
    )
    .bind(user.tenantId, itemType, itemId, canViewInternal ? 1 : 0, limit)
    .all<{
      id: string;
      actor_id: string | null;
      actor_label: string;
      event_type: string;
      summary: string;
      content_state: string;
      metadata_json: string | null;
      recorded_at: string;
    }>();

  return rows.results.map((row) => ({
    id: row.id,
    actorDisplayName: row.actor_label || 'システム',
    action: row.event_type,
    actionLabel: USER_ACTIVITY_LABELS[row.event_type] ?? row.summary,
    status: 'allowed',
    createdAt: toIsoUtcTimestamp(row.recorded_at),
    metadata: parseSafeActivityMetadataJson(row.metadata_json),
  }));
}

export async function computeEdgeAccessVersion(
  db: D1Database,
  user: Pick<AuthUser, 'id' | 'tenantId' | 'role'>,
  authz: TargetMetadata,
  itemType: ItemTargetType,
  itemId: string
): Promise<{
  accessVersion: string;
  canViewInternal: boolean;
  commentAudiences: Audience[];
  nextSeq: number;
}> {
  const canViewInternal = canUserViewInternalTimeline(user, authz.effectiveRole);
  const scopeRev = await readScopeRevision(db, user.tenantId, itemType, itemId);
  const roleSig = [...authz.grantedRoles].sort().join(',') || 'none';
  const accessVersion = [
    'v1',
    authz.effectiveRole ?? 'none',
    canViewInternal ? '1' : '0',
    roleSig,
    String(scopeRev.projectionEpoch),
  ].join(':');
  return {
    accessVersion,
    canViewInternal,
    commentAudiences: canViewInternal ? ['participants', 'internal'] : ['participants'],
    nextSeq: scopeRev.nextSeq,
  };
}

export async function listItemTimelinePage(
  db: D1Database,
  user: Pick<AuthUser, 'id' | 'tenantId' | 'role'>,
  authz: TargetMetadata,
  params: {
    itemType: ItemTargetType;
    itemId: string;
    filter?: TimelineFilter;
    cursor?: string;
    limit?: number;
  }
): Promise<TimelinePage> {
  const requestedLimit = params.limit ?? LIMITS.pageSizeDefault;
  if (!Number.isSafeInteger(requestedLimit) || requestedLimit < 1 || requestedLimit > LIMITS.pageSizeMax) {
    throw new TimelineProjectionError(
      400,
      'INVALID_LIMIT',
      `limit must be an integer between 1 and ${LIMITS.pageSizeMax}`
    );
  }

  const { eventTypes, filterHash } = await normalizeEdgeTimelineFilter(params.filter);
  const rev = await computeEdgeAccessVersion(
    db,
    user,
    authz,
    params.itemType,
    params.itemId
  );

  let viewId: string = crypto.randomUUID();
  let upperSeq = Math.max(0, rev.nextSeq - 1);
  let lastSeq: number | null = null;

  if (params.cursor) {
    const cursorRow = await db
      .prepare(
        `SELECT token, viewer_id, item_type, item_id, filter_hash, view_id,
                access_version, upper_seq, last_seq, expires_at
           FROM item_timeline_cursors
          WHERE tenant_id = ? AND token = ?`
      )
      .bind(user.tenantId, params.cursor)
      .first<{
        token: string;
        viewer_id: string;
        item_type: string;
        item_id: string;
        filter_hash: string;
        view_id: string;
        access_version: string;
        upper_seq: number;
        last_seq: number;
        expires_at: string;
      }>();

    if (
      !cursorRow ||
      cursorRow.viewer_id !== user.id ||
      cursorRow.item_type !== params.itemType ||
      cursorRow.item_id !== params.itemId ||
      cursorRow.filter_hash !== filterHash
    ) {
      throw new TimelineProjectionError(
        409,
        'CURSOR_EXPIRED',
        'Timeline cursor is expired or no longer valid'
      );
    }
    if (cursorRow.access_version !== rev.accessVersion) {
      throw new TimelineProjectionError(
        409,
        'VIEW_CHANGED',
        'Timeline access state changed; reload the timeline view'
      );
    }
    if (new Date(cursorRow.expires_at).getTime() <= Date.now()) {
      throw new TimelineProjectionError(
        409,
        'CURSOR_EXPIRED',
        'Timeline cursor is expired or no longer valid'
      );
    }

    viewId = cursorRow.view_id;
    upperSeq = Number(cursorRow.upper_seq);
    lastSeq = Number(cursorRow.last_seq);
  }

  const bindings: Array<string | number> = [
    user.tenantId,
    params.itemType,
    params.itemId,
    upperSeq,
    rev.canViewInternal ? 1 : 0,
  ];
  let extraSql = '';
  if (lastSeq !== null) {
    extraSql += ' AND seq < ?';
    bindings.push(lastSeq);
  }
  if (eventTypes.length > 0) {
    const placeholders = eventTypes.map(() => '?').join(', ');
    extraSql += ` AND event_type IN (${placeholders})`;
    bindings.push(...eventTypes);
  }
  bindings.push(requestedLimit + 1);

  const queryRes = await db
    .prepare(
      `SELECT id, tenant_id, item_type, item_id, seq, projection_version,
              family, event_type, audience, content_state, actor_kind, actor_id,
              actor_label, summary, body_text, changes_json, metadata_json,
              source_name, source_event_id, recorded_at, occurred_at, updated_at
         FROM item_timeline_entries
        WHERE tenant_id = ?
          AND item_type = ?
          AND item_id = ?
          AND seq <= ?
          AND (audience = 'participants' OR ? = 1)
          ${extraSql}
        ORDER BY seq DESC
        LIMIT ?`
    )
    .bind(...bindings)
    .all<TimelineEntryRow>();

  const fetched = queryRes.results;
  const hasMoreRows = fetched.length > requestedLimit;
  const candidateRows = hasMoreRows ? fetched.slice(0, requestedLimit) : fetched;

  const encoder = new TextEncoder();
  const entries: TimelineEntry[] = [];
  let acceptedBytes = 0;
  let lastAcceptedSeq: number | null = null;
  let truncatedByBytes = false;

  for (const row of candidateRows) {
    const entry = rowToEdgeTimelineEntry(row);
    const entryBytes = encoder.encode(JSON.stringify(entry)).length;
    if (
      entries.length > 0 &&
      acceptedBytes + entryBytes > LIMITS.pageResponseBytesMax - PAGE_ENVELOPE_HEADROOM_BYTES
    ) {
      truncatedByBytes = true;
      break;
    }
    if (entryBytes > LIMITS.entryBytesMax) {
      throw new TimelineProjectionError(500, 'ENTRY_TOO_LARGE', 'Timeline entry exceeds size limit');
    }
    entries.push(entry);
    acceptedBytes += entryBytes;
    lastAcceptedSeq = Number(row.seq);
  }

  let nextCursor: string | null = null;
  if ((hasMoreRows || truncatedByBytes) && lastAcceptedSeq !== null) {
    const token = randomTokenBase64Url(32);
    const expiresAt = new Date(Date.now() + CURSOR_TTL_MS).toISOString();
    await db
      .prepare(
        `INSERT INTO item_timeline_cursors (
           token, tenant_id, viewer_id, item_type, item_id, filter_hash,
           view_id, access_version, upper_seq, last_seq, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        token,
        user.tenantId,
        user.id,
        params.itemType,
        params.itemId,
        filterHash,
        viewId,
        rev.accessVersion,
        upperSeq,
        lastAcceptedSeq,
        expiresAt,
        new Date().toISOString()
      )
      .run();
    nextCursor = token;
  }

  const scope = {
    tenantId: user.tenantId,
    subject: {
      type: params.itemType,
      id: params.itemId,
    },
  };

  const page: TimelinePage = {
    viewId,
    accessVersion: rev.accessVersion,
    scope,
    entries,
    nextCursor,
    capabilities: {
      commentAudiences: rev.commentAudiences,
      maxCommentBytes: EDGE_MAX_COMMENT_BYTES,
    },
  };

  const validated = validateTimelinePage(page, {
    expectedScope: scope,
    expectedViewId: viewId,
  });
  if (!validated.ok) {
    throw new TimelineProjectionError(
      500,
      'CONTRACT_INVALID',
      `Timeline page contract validation failed: ${validated.issues.map((i) => i.code).join(',')}`
    );
  }

  return page;
}

export async function getItemTimelineSubmissionStatus(
  db: D1Database,
  user: Pick<AuthUser, 'id' | 'tenantId'>,
  itemType: ItemTargetType,
  itemId: string,
  submissionId: string
): Promise<SubmissionStatus> {
  const existing = await db
    .prepare(
      `SELECT submission_id, item_type, item_id, status, entry_id, committed_at,
              rejection_code, rejection_message
         FROM item_timeline_submissions
        WHERE tenant_id = ? AND actor_id = ? AND submission_id = ?`
    )
    .bind(user.tenantId, user.id, submissionId)
    .first<{
      submission_id: string;
      item_type: ItemTargetType;
      item_id: string;
      status: 'committed' | 'pending' | 'rejected';
      entry_id: string | null;
      committed_at: string | null;
      rejection_code: string | null;
      rejection_message: string | null;
    }>();

  if (!existing || existing.item_type !== itemType || existing.item_id !== itemId) {
    return { status: 'unknown' };
  }
  if (existing.status === 'committed' && existing.entry_id && existing.committed_at) {
    return {
      status: 'committed',
      receipt: {
        submissionId: existing.submission_id,
        scope: {
          tenantId: user.tenantId,
          subject: { type: itemType, id: itemId },
        },
        entryId: existing.entry_id,
        committedAt: toIsoUtcTimestamp(existing.committed_at),
        projection: 'ready',
      },
    };
  }
  if (existing.status === 'rejected') {
    return {
      status: 'rejected',
      code: existing.rejection_code ?? 'REJECTED',
      message: existing.rejection_message ?? 'コメント投稿が拒否されました',
    };
  }
  return { status: 'pending', retryAfterMs: 1000 };
}

export async function allocateEdgeTimelineSeq(
  db: D1Database,
  tenantId: string,
  itemType: ItemTargetType,
  itemId: string,
  nowIso: string
): Promise<number> {
  const { seq } = await ensureAndAllocateSeq(db, tenantId, itemType, itemId, nowIso);
  return seq;
}

export function validateValidatedSubmissionStatus(
  status: SubmissionStatus,
  tenantId: string,
  itemType: ItemTargetType,
  itemId: string,
  submissionId: string
): SubmissionStatus {
  const validated = validateSubmissionStatus(status, {
    expectedScope: {
      tenantId,
      subject: { type: itemType, id: itemId },
    },
    expectedSubmissionId: submissionId,
  });
  if (!validated.ok) {
    throw new TimelineProjectionError(500, 'CONTRACT_INVALID', 'Invalid SubmissionStatus');
  }
  return status;
}
