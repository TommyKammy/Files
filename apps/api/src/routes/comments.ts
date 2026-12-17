import { Hono } from 'hono';
import { LIMITS } from '@timelinekit/core';
import { sessionAuthMiddleware } from '../middleware/session-auth';
import { buildAuditLogStmt } from '../services/audit';
import { getAuthenticatedUser } from '../services/authorization';
import {
  normalizeTargetId,
  parseItemTargetType,
  verifyItemTargetAccess,
  type ItemTargetType,
} from '../services/item-target-access';
import { createUserNotification } from '../services/notifications';
import {
  allocateEdgeTimelineSeq,
  bumpTimelineProjectionEpoch,
  canUserViewInternalTimeline,
  EDGE_MAX_COMMENT_BYTES,
  getItemTimelineSubmissionStatus,
  listItemTimelineActivities,
  listItemTimelinePage,
  normalizePlainCommentBodyForTimeline,
  sha256Hex,
  TimelineProjectionError,
  validateValidatedSubmissionStatus,
} from '../services/timeline-projection';
import type { OidcHonoEnv } from '../types/oidc';

interface CommentRow {
  id: string;
  tenant_id: string;
  item_type: ItemTargetType;
  item_id: string;
  author_id: string;
  body: string;
  mentions_json: string;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
  author_display_name: string | null;
  author_email: string | null;
}

interface TenantUserRow {
  id: string;
  email: string;
  display_name: string | null;
}

const MAX_COMMENT_LENGTH = 2000;
const DEFAULT_COMMENTS_LIMIT = 50;
const MAX_COMMENTS_LIMIT = 100;
const ACTIVITY_LIMIT = 50;
const TIMELINE_COMMENT_KEYS = new Set([
  'submissionId',
  'audience',
  'body',
]);
const TIMELINE_PLAIN_BODY_KEYS = new Set(['format', 'text']);

function parseCommentBody(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length < 1 || trimmed.length > MAX_COMMENT_LENGTH) return null;
  return trimmed;
}

function parseLimit(raw: string | undefined): number {
  if (!raw) return DEFAULT_COMMENTS_LIMIT;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 1) return DEFAULT_COMMENTS_LIMIT;
  return Math.min(parsed, MAX_COMMENTS_LIMIT);
}

function parseOffset(raw: string | undefined): number {
  if (!raw) return 0;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) return 0;
  return parsed;
}

function parseMentionsJson(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((id): id is string => typeof id === 'string');
  } catch {
    return [];
  }
}

export function extractMentionTokens(body: string): string[] {
  const tokens = new Set<string>();
  const regex =
    /(?:^|[\s(「『【\[,;])@([a-zA-Z0-9._%+-]+(?:@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})?)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(body)) !== null) {
    const token = match[1]?.trim().toLowerCase();
    if (token) {
      tokens.add(token);
    }
  }
  return Array.from(tokens);
}

async function resolveMentionedUserIds(
  db: D1Database,
  tenantId: string,
  body: string
): Promise<string[]> {
  const tokens = extractMentionTokens(body);
  if (tokens.length === 0) return [];

  const usersResult = await db
    .prepare(
      `SELECT id, email, display_name
         FROM users
        WHERE tenant_id = ?
          AND status = 'active'`
    )
    .bind(tenantId)
    .all<TenantUserRow>();

  const resolved = new Set<string>();
  for (const token of tokens) {
    for (const user of usersResult.results) {
      const emailLower = user.email.toLowerCase();
      const localPart = emailLower.split('@')[0] ?? '';
      const displayLower = user.display_name?.trim().toLowerCase() ?? '';
      if (
        token === emailLower ||
        token === localPart ||
        (displayLower && token === displayLower)
      ) {
        resolved.add(user.id);
      }
    }
  }
  return Array.from(resolved);
}

function formatComment(row: CommentRow) {
  return {
    id: row.id,
    itemType: row.item_type,
    itemId: row.item_id,
    authorId: row.author_id,
    authorDisplayName: row.author_display_name ?? row.author_email ?? '不明なユーザー',
    authorEmail: row.author_email,
    body: row.body,
    mentions: parseMentionsJson(row.mentions_json),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export const itemCommentsRoutes = new Hono<OidcHonoEnv>();
itemCommentsRoutes.use('*', sessionAuthMiddleware({ required: true }));

/** GET /api/items/:itemType/:itemId/comments */
itemCommentsRoutes.get('/:itemType/:itemId/comments', async (c) => {
  const user = getAuthenticatedUser(c);
  const itemType = parseItemTargetType(c.req.param('itemType'));
  if (!itemType) {
    return c.json({ error: 'Invalid itemType' }, 400);
  }
  const itemId = normalizeTargetId(c.req.param('itemId'));
  if (!itemId) {
    return c.json({ error: 'Invalid itemId' }, 400);
  }

  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    itemType,
    itemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }

  const limit = parseLimit(c.req.query('limit'));
  const offset = parseOffset(c.req.query('offset'));

  const [rows, countRow] = await Promise.all([
    c.env.DB.prepare(
      `SELECT c.id, c.tenant_id, c.item_type, c.item_id, c.author_id,
              c.body, c.mentions_json, c.created_at, c.updated_at, c.deleted_at,
              u.display_name AS author_display_name, u.email AS author_email
         FROM item_comments c
         LEFT JOIN users u ON u.id = c.author_id AND u.tenant_id = c.tenant_id
        WHERE c.tenant_id = ?
          AND c.item_type = ?
          AND c.item_id = ?
          AND c.deleted_at IS NULL
        ORDER BY c.created_at ASC, c.id ASC
        LIMIT ? OFFSET ?`
    )
      .bind(user.tenantId, itemType, itemId, limit, offset)
      .all<CommentRow>(),
    c.env.DB.prepare(
      `SELECT COUNT(*) AS total
         FROM item_comments
        WHERE tenant_id = ?
          AND item_type = ?
          AND item_id = ?
          AND deleted_at IS NULL`
    )
      .bind(user.tenantId, itemType, itemId)
      .first<{ total: number }>(),
  ]);

  return c.json({
    comments: rows.results.map(formatComment),
    total: Number(countRow?.total ?? 0),
    limit,
    offset,
  });
});

/** POST /api/items/:itemType/:itemId/comments */
itemCommentsRoutes.post('/:itemType/:itemId/comments', async (c) => {
  const user = getAuthenticatedUser(c);
  const itemType = parseItemTargetType(c.req.param('itemType'));
  if (!itemType) {
    return c.json({ error: 'Invalid itemType' }, 400);
  }
  const itemId = normalizeTargetId(c.req.param('itemId'));
  if (!itemId) {
    return c.json({ error: 'Invalid itemId' }, 400);
  }

  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    itemType,
    itemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }

  const payload = (await c.req.json().catch(() => null)) as {
    body?: unknown;
  } | null;
  let body: string;
  try {
    body = normalizePlainCommentBodyForTimeline(payload?.body);
  } catch (err) {
    if (err instanceof TimelineProjectionError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    throw err;
  }

  const mentionedUserIds = await resolveMentionedUserIds(
    c.env.DB,
    user.tenantId,
    body
  );
  const commentId = crypto.randomUUID();
  const nowIso = new Date().toISOString();
  const mentionsJson = JSON.stringify(mentionedUserIds);
  const seq = await allocateEdgeTimelineSeq(
    c.env.DB,
    user.tenantId,
    itemType,
    itemId,
    nowIso
  );
  const actorLabel = user.displayName ?? user.email;

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO item_comments (
         id, tenant_id, item_type, item_id, author_id, body, mentions_json, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      commentId,
      user.tenantId,
      itemType,
      itemId,
      user.id,
      body,
      mentionsJson,
      nowIso,
      nowIso
    ),
    c.env.DB.prepare(
      `INSERT INTO item_timeline_entries (
         id, tenant_id, item_type, item_id, seq, projection_version,
         family, event_type, audience, content_state,
         actor_kind, actor_id, actor_label, summary, body_text, changes_json, metadata_json,
         source_name, source_event_id, recorded_at, occurred_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, 1, 'comment', 'comment.created', 'participants', 'visible', 'user', ?, ?, 'コメントを投稿しました', ?, NULL, NULL, 'files-api', ?, ?, NULL, ?)`
    ).bind(
      commentId,
      user.tenantId,
      itemType,
      itemId,
      seq,
      user.id,
      actorLabel,
      body,
      commentId,
      nowIso,
      nowIso
    ),
    buildAuditLogStmt(c.env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: c.req.header('CF-Connecting-IP') ?? null,
      action: 'comment.create',
      targetType: itemType,
      targetId: itemId,
      classificationSnapshot: authz.classification,
      metadata: {
        commentId,
        mentionedUserIds,
      },
      nowIso,
    }),
  ]);

  if (mentionedUserIds.length > 0) {
    const actorLabel = user.displayName ?? user.email;
    await Promise.all(
      mentionedUserIds.map((mentionedUserId) =>
        createUserNotification(
          c.env.DB,
          {
            tenantId: user.tenantId,
            userId: mentionedUserId,
            type: 'mention',
            title: `${actorLabel} さんがあなたをメンションしました`,
            body: body.slice(0, 140),
            targetType: itemType,
            targetId: itemId,
            actorId: user.id,
            nowIso,
          },
          c.env
        )
      )
    );
  }

  return c.json(
    {
      comment: {
        id: commentId,
        itemType,
        itemId,
        authorId: user.id,
        authorDisplayName: user.displayName ?? user.email,
        authorEmail: user.email,
        body,
        mentions: mentionedUserIds,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      mentionedUserIds,
    },
    201
  );
});

/** GET /api/items/:itemType/:itemId/activity — projected user feed (`OBS-01`: never reads audit_logs) */
itemCommentsRoutes.get('/:itemType/:itemId/activity', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const itemType = parseItemTargetType(c.req.param('itemType'));
  if (!itemType) {
    return c.json({ error: 'Invalid itemType' }, 400);
  }
  const itemId = normalizeTargetId(c.req.param('itemId'));
  if (!itemId) {
    return c.json({ error: 'Invalid itemId' }, 400);
  }

  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    itemType,
    itemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }

  const activities = await listItemTimelineActivities(
    c.env.DB,
    user,
    authz.access,
    itemType,
    itemId,
    ACTIVITY_LIMIT
  );

  return c.json({ activities });
});

/** GET /api/items/:itemType/:itemId/timeline — TimelineKit paginated page */
itemCommentsRoutes.get('/:itemType/:itemId/timeline', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const itemType = parseItemTargetType(c.req.param('itemType'));
  if (!itemType) {
    return c.json({ error: 'Invalid itemType' }, 400);
  }
  const itemId = normalizeTargetId(c.req.param('itemId'));
  if (!itemId) {
    return c.json({ error: 'Invalid itemId' }, 400);
  }

  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    itemType,
    itemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }

  const limitRaw = c.req.query('limit');
  const limit = limitRaw ? Number.parseInt(limitRaw, 10) : undefined;
  const cursor = c.req.query('cursor');
  const eventTypes = c.req.queries('eventType') ?? [];
  const filter = eventTypes.length > 0 ? { eventTypes } : undefined;

  try {
    const page = await listItemTimelinePage(c.env.DB, user, authz.access, {
      itemType,
      itemId,
      limit,
      cursor,
      filter,
    });
    return c.json(page);
  } catch (err) {
    if (err instanceof TimelineProjectionError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    throw err;
  }
});

/** POST /api/items/:itemType/:itemId/timeline/comments — TimelineKit idempotent comment submission */
itemCommentsRoutes.post('/:itemType/:itemId/timeline/comments', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const user = getAuthenticatedUser(c);
  const itemType = parseItemTargetType(c.req.param('itemType'));
  if (!itemType) {
    return c.json({ error: 'Invalid itemType' }, 400);
  }
  const itemId = normalizeTargetId(c.req.param('itemId'));
  if (!itemId) {
    return c.json({ error: 'Invalid itemId' }, 400);
  }

  const rawBody = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    return c.json({ error: 'JSON object payload required', code: 'INVALID_REQUEST' }, 400);
  }
  for (const key of Object.keys(rawBody)) {
    if (!TIMELINE_COMMENT_KEYS.has(key)) {
      return c.json(
        { error: `Unknown property "${key}"`, code: 'UNKNOWN_PROPERTY' },
        422
      );
    }
  }
  const { submissionId, audience, body } = rawBody;
  if (
    typeof submissionId !== 'string' ||
    submissionId.trim().length === 0 ||
    submissionId.length > LIMITS.identifierCharsMax ||
    (audience !== 'participants' && audience !== 'internal')
  ) {
    return c.json({ error: 'Invalid timeline comment payload', code: 'INVALID_REQUEST' }, 400);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return c.json({ error: 'body must be a PlainBody object', code: 'INVALID_REQUEST' }, 400);
  }
  const bodyObj = body as Record<string, unknown>;
  for (const key of Object.keys(bodyObj)) {
    if (!TIMELINE_PLAIN_BODY_KEYS.has(key)) {
      return c.json(
        { error: `Unknown property "body.${key}"`, code: 'UNKNOWN_PROPERTY' },
        422
      );
    }
  }
  if (bodyObj.format !== 'plain' || typeof bodyObj.text !== 'string') {
    return c.json(
      { error: 'body must be { format: "plain", text: string }', code: 'INVALID_REQUEST' },
      400
    );
  }

  let normalizedBody: string;
  try {
    normalizedBody = normalizePlainCommentBodyForTimeline(bodyObj.text);
  } catch (err) {
    if (err instanceof TimelineProjectionError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    throw err;
  }

  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    itemType,
    itemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }
  const canViewInternal = canUserViewInternalTimeline(user, authz.access.effectiveRole);
  if (audience === 'internal' && !canViewInternal) {
    return c.json({ error: 'Forbidden', code: 'FORBIDDEN' }, 403);
  }

  const payloadHash = await sha256Hex(
    JSON.stringify([user.tenantId, itemType, itemId, audience, 'plain', normalizedBody])
  );

  const existingSub = await c.env.DB.prepare(
    `SELECT submission_id, item_type, item_id, audience, payload_hash, status,
            entry_id, committed_at, rejection_code, rejection_message
       FROM item_timeline_submissions
      WHERE tenant_id = ? AND actor_id = ? AND submission_id = ?`
  )
    .bind(user.tenantId, user.id, submissionId)
    .first<{
      submission_id: string;
      item_type: ItemTargetType;
      item_id: string;
      audience: 'participants' | 'internal';
      payload_hash: string;
      status: 'committed' | 'pending' | 'rejected';
      entry_id: string | null;
      committed_at: string | null;
      rejection_code: string | null;
      rejection_message: string | null;
    }>();

  if (existingSub) {
    if (
      existingSub.item_type !== itemType ||
      existingSub.item_id !== itemId ||
      existingSub.audience !== audience ||
      existingSub.payload_hash !== payloadHash
    ) {
      return c.json(
        {
          error: 'submissionId reused with different scope, audience, or body',
          code: 'IDEMPOTENCY_CONFLICT',
        },
        409
      );
    }
    if (existingSub.status === 'committed' && existingSub.entry_id && existingSub.committed_at) {
      return c.json(
        validateValidatedSubmissionStatus(
          {
            status: 'committed',
            receipt: {
              submissionId: existingSub.submission_id,
              scope: {
                tenantId: user.tenantId,
                subject: { type: itemType, id: itemId },
              },
              entryId: existingSub.entry_id,
              committedAt: existingSub.committed_at,
              projection: 'ready',
            },
          },
          user.tenantId,
          itemType,
          itemId,
          submissionId
        )
      );
    }
    if (existingSub.status === 'rejected') {
      return c.json({
        status: 'rejected',
        code: existingSub.rejection_code ?? 'REJECTED',
        message: existingSub.rejection_message ?? 'コメント投稿が拒否されました',
      });
    }
    return c.json({ status: 'pending', retryAfterMs: 1000 });
  }

  const nowIso = new Date().toISOString();
  const entryId = crypto.randomUUID();
  const actorLabel = user.displayName ?? user.email;
  const mentionedUserIds =
    audience === 'participants'
      ? await resolveMentionedUserIds(c.env.DB, user.tenantId, normalizedBody)
      : [];
  const mentionsJson = JSON.stringify(mentionedUserIds);
  const seq = await allocateEdgeTimelineSeq(
    c.env.DB,
    user.tenantId,
    itemType,
    itemId,
    nowIso
  );

  const commentSourceEventId = `sub:${await sha256Hex(`${user.id}:${submissionId}`)}`;

  const stmts: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `INSERT INTO item_timeline_entries (
         id, tenant_id, item_type, item_id, seq, projection_version,
         family, event_type, audience, content_state,
         actor_kind, actor_id, actor_label, summary, body_text, changes_json, metadata_json,
         source_name, source_event_id, recorded_at, occurred_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, 1, 'comment', 'comment.created', ?, 'visible', 'user', ?, ?, ?, ?, NULL, NULL, 'files-api', ?, ?, NULL, ?)`
    ).bind(
      entryId,
      user.tenantId,
      itemType,
      itemId,
      seq,
      audience,
      user.id,
      actorLabel,
      audience === 'internal' ? '内部メモを投稿しました' : 'コメントを投稿しました',
      normalizedBody,
      commentSourceEventId,
      nowIso,
      nowIso
    ),
    c.env.DB.prepare(
      `INSERT INTO item_timeline_submissions (
         tenant_id, actor_id, submission_id, item_type, item_id, audience,
         body_format, payload_hash, status, entry_id, committed_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'plain', ?, 'committed', ?, ?, ?)`
    ).bind(
      user.tenantId,
      user.id,
      submissionId,
      itemType,
      itemId,
      audience,
      payloadHash,
      entryId,
      nowIso,
      nowIso
    ),
    buildAuditLogStmt(c.env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: c.req.header('CF-Connecting-IP') ?? null,
      action: 'comment.create',
      targetType: itemType,
      targetId: itemId,
      classificationSnapshot: authz.classification,
      metadata: {
        commentId: entryId,
        submissionId,
        audience,
        mentionedUserIds,
        maxBytes: EDGE_MAX_COMMENT_BYTES,
      },
      nowIso,
    }),
  ];

  if (audience === 'participants') {
    stmts.unshift(
      c.env.DB.prepare(
        `INSERT INTO item_comments (
           id, tenant_id, item_type, item_id, author_id, body, mentions_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        entryId,
        user.tenantId,
        itemType,
        itemId,
        user.id,
        normalizedBody,
        mentionsJson,
        nowIso,
        nowIso
      )
    );
  }

  await c.env.DB.batch(stmts);

  if (mentionedUserIds.length > 0) {
    await Promise.all(
      mentionedUserIds.map((mentionedUserId) =>
        createUserNotification(
          c.env.DB,
          {
            tenantId: user.tenantId,
            userId: mentionedUserId,
            type: 'mention',
            title: `${actorLabel} さんがあなたをメンションしました`,
            body: normalizedBody.slice(0, 140),
            targetType: itemType,
            targetId: itemId,
            actorId: user.id,
            nowIso,
          },
          c.env
        )
      )
    );
  }

  return c.json(
    validateValidatedSubmissionStatus(
      {
        status: 'committed',
        receipt: {
          submissionId,
          scope: {
            tenantId: user.tenantId,
            subject: { type: itemType, id: itemId },
          },
          entryId,
          committedAt: nowIso,
          projection: 'ready',
        },
      },
      user.tenantId,
      itemType,
      itemId,
      submissionId
    )
  );
});

/** GET /api/items/:itemType/:itemId/timeline/submissions/:submissionId */
itemCommentsRoutes.get(
  '/:itemType/:itemId/timeline/submissions/:submissionId',
  async (c) => {
    c.header('Cache-Control', 'private, no-store');
    const user = getAuthenticatedUser(c);
    const itemType = parseItemTargetType(c.req.param('itemType'));
    if (!itemType) {
      return c.json({ error: 'Invalid itemType' }, 400);
    }
    const itemId = normalizeTargetId(c.req.param('itemId'));
    if (!itemId) {
      return c.json({ error: 'Invalid itemId' }, 400);
    }
    const submissionId = c.req.param('submissionId');

    const authz = await verifyItemTargetAccess(
      c.env.DB,
      user,
      itemType,
      itemId,
      'read'
    );
    if (!authz.ok) {
      return c.json({ error: authz.error }, authz.status);
    }

    const status = await getItemTimelineSubmissionStatus(
      c.env.DB,
      user,
      itemType,
      itemId,
      submissionId
    );
    return c.json(status);
  }
);

export const commentRoutes = new Hono<OidcHonoEnv>();
commentRoutes.use('*', sessionAuthMiddleware({ required: true }));

/** PATCH /api/comments/:commentId */
commentRoutes.patch('/:commentId', async (c) => {
  const user = getAuthenticatedUser(c);
  const commentId = normalizeTargetId(c.req.param('commentId'));
  if (!commentId) {
    return c.json({ error: 'Invalid commentId' }, 400);
  }

  const existingComment = await c.env.DB.prepare(
    `SELECT c.id, c.tenant_id, c.item_type, c.item_id, c.author_id,
            c.body, c.mentions_json, c.created_at, c.updated_at, c.deleted_at,
            u.display_name AS author_display_name, u.email AS author_email
       FROM item_comments c
       LEFT JOIN users u ON u.id = c.author_id AND u.tenant_id = c.tenant_id
      WHERE c.id = ?
        AND c.tenant_id = ?
        AND c.deleted_at IS NULL`
  )
    .bind(commentId, user.tenantId)
    .first<CommentRow>();

  const existingTimeline = await c.env.DB.prepare(
    `SELECT id, item_type, item_id, actor_id, actor_label, audience, body_text, recorded_at, updated_at
       FROM item_timeline_entries
      WHERE id = ?
        AND tenant_id = ?
        AND family = 'comment'
        AND content_state = 'visible'`
  )
    .bind(commentId, user.tenantId)
    .first<{
      id: string;
      item_type: ItemTargetType;
      item_id: string;
      actor_id: string | null;
      actor_label: string;
      audience: 'participants' | 'internal';
      body_text: string | null;
      recorded_at: string;
      updated_at: string;
    }>();

  if (!existingComment && !existingTimeline) {
    return c.json({ error: 'Comment not found' }, 404);
  }

  const targetItemType = existingComment?.item_type ?? existingTimeline!.item_type;
  const targetItemId = existingComment?.item_id ?? existingTimeline!.item_id;
  const authorId = existingComment?.author_id ?? existingTimeline!.actor_id;

  // Re-verify active target item access (`AC-04`) before author/admin checks.
  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    targetItemType,
    targetItemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }
  if (
    existingTimeline?.audience === 'internal' &&
    !canUserViewInternalTimeline(user, authz.access.effectiveRole)
  ) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const isAdmin =
    user.userType !== 'guest' &&
    (user.role === 'sys_admin' || user.role === 'sec_admin');
  if (authorId !== user.id && !isAdmin) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const payload = (await c.req.json().catch(() => null)) as {
    body?: unknown;
  } | null;
  let body: string;
  try {
    body = normalizePlainCommentBodyForTimeline(payload?.body);
  } catch (err) {
    if (err instanceof TimelineProjectionError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    throw err;
  }

  const mentionedUserIds = await resolveMentionedUserIds(
    c.env.DB,
    user.tenantId,
    body
  );
  const nowIso = new Date().toISOString();
  const mentionsJson = JSON.stringify(mentionedUserIds);

  const stmts: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `UPDATE item_timeline_entries
          SET body_text = ?, projection_version = projection_version + 1, updated_at = ?
        WHERE id = ? AND tenant_id = ? AND family = 'comment' AND content_state = 'visible'`
    ).bind(body, nowIso, commentId, user.tenantId),
    buildAuditLogStmt(c.env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: c.req.header('CF-Connecting-IP') ?? null,
      action: 'comment.update',
      targetType: targetItemType,
      targetId: targetItemId,
      classificationSnapshot: authz.classification,
      metadata: { commentId, mentionedUserIds },
      nowIso,
    }),
  ];

  if (existingComment) {
    stmts.unshift(
      c.env.DB.prepare(
        `UPDATE item_comments
            SET body = ?, mentions_json = ?, updated_at = ?
          WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`
      ).bind(body, mentionsJson, nowIso, commentId, user.tenantId)
    );
  }

  await c.env.DB.batch(stmts);
  await bumpTimelineProjectionEpoch(
    c.env.DB,
    user.tenantId,
    targetItemType,
    targetItemId,
    nowIso
  );

  return c.json({
    comment: existingComment
      ? {
          ...formatComment(existingComment),
          body,
          mentions: mentionedUserIds,
          updatedAt: nowIso,
        }
      : {
          id: commentId,
          itemType: targetItemType,
          itemId: targetItemId,
          authorId: authorId ?? '',
          authorDisplayName: existingTimeline!.actor_label,
          authorEmail: null,
          body,
          mentions: mentionedUserIds,
          createdAt: existingTimeline!.recorded_at,
          updatedAt: nowIso,
        },
    mentionedUserIds,
  });
});

/** DELETE /api/comments/:commentId */
commentRoutes.delete('/:commentId', async (c) => {
  const user = getAuthenticatedUser(c);
  const commentId = normalizeTargetId(c.req.param('commentId'));
  if (!commentId) {
    return c.json({ error: 'Invalid commentId' }, 400);
  }

  const existingComment = await c.env.DB.prepare(
    `SELECT id, item_type, item_id, author_id
       FROM item_comments
      WHERE id = ?
        AND tenant_id = ?
        AND deleted_at IS NULL`
  )
    .bind(commentId, user.tenantId)
    .first<{ id: string; item_type: ItemTargetType; item_id: string; author_id: string }>();

  const existingTimeline = await c.env.DB.prepare(
    `SELECT id, item_type, item_id, actor_id, audience
       FROM item_timeline_entries
      WHERE id = ?
        AND tenant_id = ?
        AND family = 'comment'
        AND content_state = 'visible'`
  )
    .bind(commentId, user.tenantId)
    .first<{
      id: string;
      item_type: ItemTargetType;
      item_id: string;
      actor_id: string | null;
      audience: 'participants' | 'internal';
    }>();

  if (!existingComment && !existingTimeline) {
    return c.json({ error: 'Comment not found' }, 404);
  }

  const targetItemType = existingComment?.item_type ?? existingTimeline!.item_type;
  const targetItemId = existingComment?.item_id ?? existingTimeline!.item_id;
  const authorId = existingComment?.author_id ?? existingTimeline!.actor_id;

  // Re-verify active target item access (`AC-04`) before author/admin checks.
  const authz = await verifyItemTargetAccess(
    c.env.DB,
    user,
    targetItemType,
    targetItemId,
    'read'
  );
  if (!authz.ok) {
    return c.json({ error: authz.error }, authz.status);
  }
  if (
    existingTimeline?.audience === 'internal' &&
    !canUserViewInternalTimeline(user, authz.access.effectiveRole)
  ) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const isAdmin =
    user.userType !== 'guest' &&
    (user.role === 'sys_admin' || user.role === 'sec_admin');
  if (authorId !== user.id && !isAdmin) {
    return c.json({ error: 'Forbidden' }, 403);
  }

  const nowIso = new Date().toISOString();
  const stmts: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `UPDATE item_timeline_entries
          SET content_state = 'deleted',
              body_text = NULL,
              changes_json = NULL,
              summary = '削除されたコメント',
              projection_version = projection_version + 1,
              updated_at = ?
        WHERE id = ? AND tenant_id = ? AND family = 'comment' AND content_state = 'visible'`
    ).bind(nowIso, commentId, user.tenantId),
    buildAuditLogStmt(c.env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: c.req.header('CF-Connecting-IP') ?? null,
      action: 'comment.delete',
      targetType: targetItemType,
      targetId: targetItemId,
      classificationSnapshot: authz.classification,
      metadata: { commentId },
      nowIso,
    }),
  ];

  if (existingComment) {
    stmts.unshift(
      c.env.DB.prepare(
        `UPDATE item_comments
            SET deleted_at = ?, updated_at = ?
          WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`
      ).bind(nowIso, nowIso, commentId, user.tenantId)
    );
  }

  await c.env.DB.batch(stmts);
  await bumpTimelineProjectionEpoch(
    c.env.DB,
    user.tenantId,
    targetItemType,
    targetItemId,
    nowIso
  );

  return c.json({ ok: true, id: commentId });
});
