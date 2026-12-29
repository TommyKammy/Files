import crypto from 'node:crypto';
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
import { sql, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import type { OltpDatabase } from '../db/types.js';
import {
  can,
  isTenantAdmin,
  type ClassificationLabel,
  type ResourceRole,
  type UserType,
} from '../domain/capabilities.js';
import {
  type AuditScopeSnapshot,
  enqueueOutboxEvent,
  type OutboxCapacityPolicy,
  recordAuditLog,
} from '../outbox/outbox-service.js';
import {
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  type OltpAuthUser,
  type TargetMetadata,
} from './authorization-repository.js';
import { OltpDomainError } from './folder-repository.js';

export type TimelineItemType = 'file' | 'folder';

export const OLTP_MAX_COMMENT_BYTES = 8192;
const CURSOR_TTL_MS = 15 * 60 * 1000;
const PAGE_ENVELOPE_HEADROOM_BYTES = 4096;

export interface ActiveTimelineAccess {
  access: TargetMetadata;
  canViewInternal: boolean;
  canComment: boolean;
  commentAudiences: Audience[];
  accessVersion: string;
  scopeNextSeq: bigint;
}

export interface IngestTimelineEventInput {
  tenantId: string;
  itemType: TimelineItemType;
  itemId: string;
  family: 'comment' | 'change' | 'activity';
  eventType: string;
  audience?: Audience;
  actorKind: 'user' | 'service' | 'system';
  actorId?: string | null;
  actorLabel: string;
  summary: string;
  bodyText?: string | null;
  changes?: ChangeView[] | null;
  sourceName: string;
  sourceEventId?: string | null;
  occurredAt?: Date | null;
}

function toIsoUtc(value: Date | string): string {
  const date = value instanceof Date ? value : new Date(value);
  return date.toISOString();
}

export function normalizePlainCommentBody(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new OltpDomainError('INVALID_BODY', 400, 'Comment body must be a string');
  }
  const normalized = raw.replace(/\r\n?/g, '\n');
  if (normalized.trim().length === 0) {
    throw new OltpDomainError('INVALID_BODY', 400, 'Comment body cannot be blank');
  }
  const byteLength = Buffer.byteLength(normalized, 'utf8');
  if (byteLength > OLTP_MAX_COMMENT_BYTES || byteLength > LIMITS.plainTextBytesMax) {
    throw new OltpDomainError(
      'COMMENT_TOO_LARGE',
      400,
      `Comment body exceeds ${OLTP_MAX_COMMENT_BYTES} UTF-8 bytes`
    );
  }
  return normalized;
}

export function normalizeTimelineFilter(filter?: TimelineFilter): {
  eventTypes: string[];
  filterHash: string;
} {
  const rawList = filter?.eventTypes ?? [];
  const unique = Array.from(
    new Set(
      rawList
        .map((v) => v.trim())
        .filter((v) => v.length > 0 && v.length <= LIMITS.identifierCharsMax)
    )
  ).sort();
  if (unique.length > LIMITS.filterEventTypesMax) {
    throw new OltpDomainError(
      'INVALID_FILTER',
      400,
      `Filter cannot contain more than ${LIMITS.filterEventTypesMax} distinct event types`
    );
  }
  const filterHash = crypto
    .createHash('sha256')
    .update(JSON.stringify(unique))
    .digest('hex');
  return { eventTypes: unique, filterHash };
}

function hashCommentSubmissionPayload(params: {
  tenantId: string;
  itemType: TimelineItemType;
  itemId: string;
  audience: Audience;
  bodyFormat: 'plain';
  normalizedBody: string;
}): string {
  return crypto
    .createHash('sha256')
    .update(
      JSON.stringify([
        params.tenantId,
        params.itemType,
        params.itemId,
        params.audience,
        params.bodyFormat,
        params.normalizedBody,
      ])
    )
    .digest('hex');
}

async function lockTimelineSubmissionKey(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  actorId: string,
  submissionId: string
): Promise<void> {
  await sql`
    SELECT pg_advisory_xact_lock(
      hashtext('oltp_timeline_submission'),
      hashtext(${`${tenantId}:${actorId}:${submissionId}`})
    )
  `.execute(tx);
}

async function ensureAndLockScope(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  itemType: TimelineItemType,
  itemId: string
): Promise<{ nextSeq: bigint; projectionEpoch: bigint }> {
  await sql`
    INSERT INTO timeline_scopes (tenant_id, item_type, item_id)
    VALUES (${tenantId}, ${itemType}, ${itemId})
    ON CONFLICT (tenant_id, item_type, item_id) DO NOTHING
  `.execute(tx);

  const row = await tx
    .selectFrom('timeline_scopes')
    .select(['next_seq', 'projection_epoch'])
    .where('tenant_id', '=', tenantId)
    .where('item_type', '=', itemType)
    .where('item_id', '=', itemId)
    .forUpdate()
    .executeTakeFirstOrThrow();

  return {
    nextSeq: BigInt(row.next_seq),
    projectionEpoch: BigInt(row.projection_epoch),
  };
}

async function readScopeRevision(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  itemType: TimelineItemType,
  itemId: string
): Promise<{ nextSeq: bigint; projectionEpoch: bigint }> {
  const row = await tx
    .selectFrom('timeline_scopes')
    .select(['next_seq', 'projection_epoch'])
    .where('tenant_id', '=', tenantId)
    .where('item_type', '=', itemType)
    .where('item_id', '=', itemId)
    .executeTakeFirst();

  return {
    nextSeq: row ? BigInt(row.next_seq) : 1n,
    projectionEpoch: row ? BigInt(row.projection_epoch) : 1n,
  };
}

export function canUserViewInternalNotes(
  user: Pick<OltpAuthUser, 'role' | 'status'> & { userType?: UserType },
  effectiveRole: ResourceRole | null
): boolean {
  if (user.status !== 'active' || user.userType === 'guest') {
    return false;
  }
  return (
    isTenantAdmin(user) ||
    effectiveRole === 'owner' ||
    effectiveRole === 'co_owner'
  );
}

export async function verifyActiveTimelineReadAccess(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'role' | 'status'> & { userType?: UserType },
  itemType: TimelineItemType,
  itemId: string,
  opts?: { asOf?: Date; audience?: Audience }
): Promise<ActiveTimelineAccess> {
  const asOf = opts?.asOf ?? (await readDbClockTimestampInTx(tx));
  const access = await resolveTargetAccess(tx, user, itemType, itemId, { asOf });
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    (itemType === 'file' && access.uploadState !== 'active')
  ) {
    throw new OltpDomainError('ITEM_NOT_FOUND', 404, 'Target item not found');
  }

  const requiredCap = itemType === 'file' ? 'item.preview' : 'folder.traverse';
  if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: read access required for timeline');
  }

  const canViewInternal = canUserViewInternalNotes(user, access.effectiveRole);
  if (opts?.audience === 'internal' && !canViewInternal) {
    throw new OltpDomainError(
      'FORBIDDEN',
      403,
      'Forbidden: internal notes require owner, co_owner, or admin role'
    );
  }
  const commentAudiences: Audience[] = canViewInternal
    ? ['participants', 'internal']
    : ['participants'];

  const [authzEpoch, scopeRev] = await Promise.all([
    resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf }),
    readScopeRevision(tx, user.tenantId, itemType, itemId),
  ]);

  const accessVersion = [
    'v1',
    authzEpoch,
    access.effectiveRole ?? 'none',
    canViewInternal ? '1' : '0',
    scopeRev.projectionEpoch.toString(),
  ].join(':');

  return {
    access,
    canViewInternal,
    canComment: true,
    commentAudiences,
    accessVersion,
    scopeNextSeq: scopeRev.nextSeq,
  };
}

/**
 * Ingest a trusted server-side business event into the item's user-facing
 * timeline projection (`OBS-01`). Strictly independent from `audit_logs` and
 * deduplicated by `(tenantId, itemType, itemId, sourceName, sourceEventId)`.
 */
export async function ingestSourceActivityEvent(
  tx: Transaction<OltpDatabase>,
  input: IngestTimelineEventInput
): Promise<{ entryId: string; deduplicated: boolean }> {
  const { nextSeq } = await ensureAndLockScope(
    tx,
    input.tenantId,
    input.itemType,
    input.itemId
  );

  const normalizedSourceEventId =
    input.sourceEventId && input.sourceEventId.trim().length > 0
      ? input.sourceEventId.length <= LIMITS.identifierCharsMax
        ? input.sourceEventId
        : `sha256:${crypto.createHash('sha256').update(input.sourceEventId).digest('hex')}`
      : null;

  if (normalizedSourceEventId) {
    const existingDedup = await tx
      .selectFrom('timeline_source_dedup')
      .select('entry_id')
      .where('tenant_id', '=', input.tenantId)
      .where('item_type', '=', input.itemType)
      .where('item_id', '=', input.itemId)
      .where('source_name', '=', input.sourceName)
      .where('source_event_id', '=', normalizedSourceEventId)
      .executeTakeFirst();
    if (existingDedup) {
      return { entryId: existingDedup.entry_id, deduplicated: true };
    }
  }

  const entryId = crypto.randomUUID();
  const safeSummary =
    Buffer.byteLength(input.summary, 'utf8') <= LIMITS.summaryBytesMax
      ? input.summary
      : input.summary.slice(0, 240);

  await tx
    .insertInto('timeline_entries')
    .values({
      id: entryId,
      tenant_id: input.tenantId,
      item_type: input.itemType,
      item_id: input.itemId,
      seq: nextSeq.toString(),
      projection_version: 1,
      family: input.family,
      event_type: input.eventType,
      audience: input.audience ?? 'participants',
      content_state: 'visible',
      actor_kind: input.actorKind,
      actor_id: input.actorId ?? null,
      actor_label: input.actorLabel || 'システム',
      summary: safeSummary,
      body_text: input.bodyText ?? null,
      changes_json: input.changes
        ? (JSON.stringify(input.changes) as unknown as Record<string, unknown>[])
        : null,
      source_name: input.sourceName,
      source_event_id: normalizedSourceEventId,
      occurred_at: input.occurredAt ?? null,
    })
    .execute();

  if (normalizedSourceEventId) {
    await tx
      .insertInto('timeline_source_dedup')
      .values({
        tenant_id: input.tenantId,
        item_type: input.itemType,
        item_id: input.itemId,
        source_name: input.sourceName,
        source_event_id: normalizedSourceEventId,
        entry_id: entryId,
      })
      .execute();
  }

  await tx
    .updateTable('timeline_scopes')
    .set({
      next_seq: (nextSeq + 1n).toString(),
      updated_at: new Date(),
    })
    .where('tenant_id', '=', input.tenantId)
    .where('item_type', '=', input.itemType)
    .where('item_id', '=', input.itemId)
    .execute();

  return { entryId, deduplicated: false };
}

function rowToTimelineEntry(
  row: {
    id: string;
    tenant_id: string;
    item_type: TimelineItemType;
    item_id: string;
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
    changes_json: unknown;
    source_name: string;
    source_event_id: string | null;
    recorded_at: Date | string;
    occurred_at: Date | string | null;
  }
): TimelineEntry {
  const actor =
    row.content_state === 'visible' && row.actor_id
      ? { kind: row.actor_kind, id: row.actor_id, label: row.actor_label }
      : { kind: row.actor_kind, label: row.content_state === 'visible' ? row.actor_label : '非公開' };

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
    projectionVersion: row.projection_version,
    family: row.family,
    eventType: row.event_type,
    recordedAt: toIsoUtc(row.recorded_at),
    ...(row.occurred_at ? { occurredAt: toIsoUtc(row.occurred_at) } : {}),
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
    const changes = Array.isArray(row.changes_json)
      ? (row.changes_json as ChangeView[])
      : [];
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

export async function listTimelinePage(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'role' | 'status'> & { userType?: UserType },
  params: {
    itemType: TimelineItemType;
    itemId: string;
    filter?: TimelineFilter;
    cursor?: string;
    limit?: number;
  }
): Promise<TimelinePage> {
  const requestedLimit = params.limit ?? LIMITS.pageSizeDefault;
  if (!Number.isSafeInteger(requestedLimit) || requestedLimit < 1 || requestedLimit > LIMITS.pageSizeMax) {
    throw new OltpDomainError(
      'INVALID_LIMIT',
      400,
      `limit must be an integer between 1 and ${LIMITS.pageSizeMax}`
    );
  }

  const { eventTypes, filterHash } = normalizeTimelineFilter(params.filter);
  const authz = await verifyActiveTimelineReadAccess(
    tx,
    user,
    params.itemType,
    params.itemId
  );

  let viewId: string = crypto.randomUUID();
  let upperSeq = authz.scopeNextSeq > 0n ? authz.scopeNextSeq - 1n : 0n;
  let lastSeq: bigint | null = null;

  if (params.cursor) {
    const cursorRow = await tx
      .selectFrom('timeline_cursors')
      .selectAll()
      .where('tenant_id', '=', user.tenantId)
      .where('token', '=', params.cursor)
      .executeTakeFirst();

    if (
      !cursorRow ||
      cursorRow.viewer_id !== user.id ||
      cursorRow.item_type !== params.itemType ||
      cursorRow.item_id !== params.itemId ||
      cursorRow.filter_hash !== filterHash
    ) {
      throw new OltpDomainError(
        'CURSOR_EXPIRED',
        409,
        'Timeline cursor is expired or no longer valid for this viewer and scope'
      );
    }
    if (cursorRow.access_version !== authz.accessVersion) {
      throw new OltpDomainError(
        'VIEW_CHANGED',
        409,
        'Timeline access state changed; reload the timeline view'
      );
    }
    if (new Date(cursorRow.expires_at).getTime() <= Date.now()) {
      throw new OltpDomainError(
        'CURSOR_EXPIRED',
        409,
        'Timeline cursor is expired or no longer valid for this viewer and scope'
      );
    }

    viewId = cursorRow.view_id;
    upperSeq = BigInt(cursorRow.upper_seq);
    lastSeq = BigInt(cursorRow.last_seq);
  }

  let query = tx
    .selectFrom('timeline_entries')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('item_type', '=', params.itemType)
    .where('item_id', '=', params.itemId)
    .where(sql<boolean>`seq <= ${upperSeq.toString()}::bigint`);

  if (lastSeq !== null) {
    query = query.where(sql<boolean>`seq < ${lastSeq.toString()}::bigint`);
  }
  if (!authz.canViewInternal) {
    query = query.where('audience', '=', 'participants');
  }
  if (eventTypes.length > 0) {
    query = query.where('event_type', 'in', eventTypes);
  }

  const fetched = await query
    .orderBy('seq', 'desc')
    .limit(requestedLimit + 1)
    .execute();

  const hasMoreRows = fetched.length > requestedLimit;
  const candidateRows = hasMoreRows ? fetched.slice(0, requestedLimit) : fetched;

  const entries: TimelineEntry[] = [];
  let acceptedBytes = 0;
  let lastAcceptedSeq: bigint | null = null;
  let truncatedByBytes = false;

  for (const row of candidateRows) {
    const entry = rowToTimelineEntry(row);
    const entryBytes = Buffer.byteLength(JSON.stringify(entry), 'utf8');
    if (
      entries.length > 0 &&
      acceptedBytes + entryBytes > LIMITS.pageResponseBytesMax - PAGE_ENVELOPE_HEADROOM_BYTES
    ) {
      truncatedByBytes = true;
      break;
    }
    if (entryBytes > LIMITS.entryBytesMax) {
      throw new OltpDomainError('ENTRY_TOO_LARGE', 500, 'Timeline entry exceeds contract size');
    }
    entries.push(entry);
    acceptedBytes += entryBytes;
    lastAcceptedSeq = BigInt(row.seq);
  }

  let nextCursor: string | null = null;
  if ((hasMoreRows || truncatedByBytes) && lastAcceptedSeq !== null) {
    const token = crypto.randomBytes(32).toString('base64url');
    await tx
      .insertInto('timeline_cursors')
      .values({
        token,
        tenant_id: user.tenantId,
        viewer_id: user.id,
        item_type: params.itemType,
        item_id: params.itemId,
        filter_hash: filterHash,
        view_id: viewId,
        access_version: authz.accessVersion,
        upper_seq: upperSeq.toString(),
        last_seq: lastAcceptedSeq.toString(),
        expires_at: new Date(Date.now() + CURSOR_TTL_MS),
      })
      .execute();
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
    accessVersion: authz.accessVersion,
    scope,
    entries,
    nextCursor,
    capabilities: {
      commentAudiences: authz.commentAudiences,
      maxCommentBytes: OLTP_MAX_COMMENT_BYTES,
    },
  };

  const validation = validateTimelinePage(page, {
    expectedScope: scope,
    expectedViewId: viewId,
  });
  if (!validation.ok) {
    throw new OltpDomainError(
      'CONTRACT_INVALID',
      500,
      `Timeline page contract validation failed: ${validation.issues.map((i) => i.code).join(',')}`
    );
  }

  return page;
}

export async function submitTimelineComment(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'role' | 'status'> & { userType?: UserType },
  input: {
    itemType: TimelineItemType;
    itemId: string;
    submissionId: string;
    audience: Audience;
    bodyText: unknown;
    actorDisplayName?: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<SubmissionStatus> {
  if (
    typeof input.submissionId !== 'string' ||
    input.submissionId.trim().length === 0 ||
    input.submissionId.length > LIMITS.identifierCharsMax
  ) {
    throw new OltpDomainError('INVALID_SUBMISSION_ID', 400, 'submissionId is required');
  }

  if (input.audience !== 'participants' && input.audience !== 'internal') {
    throw new OltpDomainError('INVALID_AUDIENCE', 400, 'Invalid comment audience');
  }

  const normalizedBody = normalizePlainCommentBody(input.bodyText);
  await verifyActiveTimelineReadAccess(tx, user, input.itemType, input.itemId, {
    audience: input.audience,
  });

  await lockTimelineSubmissionKey(tx, user.tenantId, user.id, input.submissionId);

  const payloadHash = hashCommentSubmissionPayload({
    tenantId: user.tenantId,
    itemType: input.itemType,
    itemId: input.itemId,
    audience: input.audience,
    bodyFormat: 'plain',
    normalizedBody,
  });

  const existingSub = await tx
    .selectFrom('timeline_submissions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('actor_id', '=', user.id)
    .where('submission_id', '=', input.submissionId)
    .executeTakeFirst();

  if (existingSub) {
    if (
      existingSub.item_type !== input.itemType ||
      existingSub.item_id !== input.itemId ||
      existingSub.audience !== input.audience ||
      existingSub.payload_hash !== payloadHash
    ) {
      throw new OltpDomainError(
        'IDEMPOTENCY_CONFLICT',
        409,
        'submissionId reused with different scope, audience, or body'
      );
    }

    if (existingSub.status === 'committed' && existingSub.entry_id && existingSub.committed_at) {
      await verifyActiveTimelineReadAccess(tx, user, input.itemType, input.itemId, {
        audience: input.audience,
      });
      return {
        status: 'committed',
        receipt: {
          submissionId: existingSub.submission_id,
          scope: {
            tenantId: user.tenantId,
            subject: { type: input.itemType, id: input.itemId },
          },
          entryId: existingSub.entry_id,
          committedAt: toIsoUtc(existingSub.committed_at),
          projection: 'ready',
        },
      };
    }
    if (existingSub.status === 'rejected') {
      await verifyActiveTimelineReadAccess(tx, user, input.itemType, input.itemId, {
        audience: input.audience,
      });
      return {
        status: 'rejected',
        code: existingSub.rejection_code ?? 'REJECTED',
        message: existingSub.rejection_message ?? 'コメント投稿が拒否されました',
      };
    }
    await verifyActiveTimelineReadAccess(tx, user, input.itemType, input.itemId, {
      audience: input.audience,
    });
    return { status: 'pending', retryAfterMs: 1000 };
  }

  const { nextSeq } = await ensureAndLockScope(
    tx,
    user.tenantId,
    input.itemType,
    input.itemId
  );
  const postLockNow = await readDbClockTimestampInTx(tx);
  const authz = await verifyActiveTimelineReadAccess(tx, user, input.itemType, input.itemId, {
    asOf: postLockNow,
    audience: input.audience,
  });

  const entryId = crypto.randomUUID();
  const operationId = crypto.randomUUID();
  const committedAt = postLockNow;
  const actorLabel = input.actorDisplayName?.trim() || user.email;
  const summary =
    input.audience === 'internal' ? '内部メモを投稿しました' : 'コメントを投稿しました';

  const commentSourceEventId = `sub:${crypto
    .createHash('sha256')
    .update(`${user.id}:${input.submissionId}`)
    .digest('hex')}`;

  await tx
    .insertInto('timeline_entries')
    .values({
      id: entryId,
      tenant_id: user.tenantId,
      item_type: input.itemType,
      item_id: input.itemId,
      seq: nextSeq.toString(),
      projection_version: 1,
      family: 'comment',
      event_type: 'comment.created',
      audience: input.audience,
      content_state: 'visible',
      actor_kind: 'user',
      actor_id: user.id,
      actor_label: actorLabel,
      summary,
      body_text: normalizedBody,
      changes_json: null,
      source_name: 'files-oltp',
      source_event_id: commentSourceEventId,
      recorded_at: committedAt,
    })
    .execute();

  await tx
    .insertInto('timeline_submissions')
    .values({
      tenant_id: user.tenantId,
      actor_id: user.id,
      submission_id: input.submissionId,
      item_type: input.itemType,
      item_id: input.itemId,
      audience: input.audience,
      body_format: 'plain',
      payload_hash: payloadHash,
      status: 'committed',
      entry_id: entryId,
      committed_at: committedAt,
    })
    .execute();

  await tx
    .updateTable('timeline_scopes')
    .set({
      next_seq: (nextSeq + 1n).toString(),
      updated_at: committedAt,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('item_type', '=', input.itemType)
    .where('item_id', '=', input.itemId)
    .execute();

  const commentScopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: input.itemType,
    targetId: input.itemId,
    classification: authz.access.classification,
    capturedAt: committedAt.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'comment.create',
    targetType: input.itemType,
    targetId: input.itemId,
    status: 'allowed',
    scopeSnapshot: commentScopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      entryId,
      submissionId: input.submissionId,
      audience: input.audience,
      classification: authz.access.classification,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'comment.created',
      sink: 'retraced',
      scopeSnapshot: commentScopeSnapshot,
      payload: {
        itemType: input.itemType,
        itemId: input.itemId,
        entryId,
        audience: input.audience,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  const result: SubmissionStatus = {
    status: 'committed',
    receipt: {
      submissionId: input.submissionId,
      scope: {
        tenantId: user.tenantId,
        subject: { type: input.itemType, id: input.itemId },
      },
      entryId,
      committedAt: committedAt.toISOString(),
      projection: 'ready',
    },
  };

  const validated = validateSubmissionStatus(result, {
    expectedScope: {
      tenantId: user.tenantId,
      subject: { type: input.itemType, id: input.itemId },
    },
    expectedSubmissionId: input.submissionId,
  });
  if (!validated.ok) {
    throw new OltpDomainError('CONTRACT_INVALID', 500, 'Submission status contract invalid');
  }
  return result;
}

export async function getTimelineSubmissionStatus(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'role' | 'status'> & { userType?: UserType },
  params: {
    itemType: TimelineItemType;
    itemId: string;
    submissionId: string;
  }
): Promise<SubmissionStatus> {
  await verifyActiveTimelineReadAccess(tx, user, params.itemType, params.itemId);

  const existingSub = await tx
    .selectFrom('timeline_submissions')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('actor_id', '=', user.id)
    .where('submission_id', '=', params.submissionId)
    .executeTakeFirst();

  if (
    !existingSub ||
    existingSub.item_type !== params.itemType ||
    existingSub.item_id !== params.itemId
  ) {
    return { status: 'unknown' };
  }

  if (existingSub.status === 'committed' && existingSub.entry_id && existingSub.committed_at) {
    return {
      status: 'committed',
      receipt: {
        submissionId: existingSub.submission_id,
        scope: {
          tenantId: user.tenantId,
          subject: { type: params.itemType, id: params.itemId },
        },
        entryId: existingSub.entry_id,
        committedAt: toIsoUtc(existingSub.committed_at),
        projection: 'ready',
      },
    };
  }

  if (existingSub.status === 'rejected') {
    return {
      status: 'rejected',
      code: existingSub.rejection_code ?? 'REJECTED',
      message: existingSub.rejection_message ?? 'コメント投稿が拒否されました',
    };
  }

  return { status: 'pending', retryAfterMs: 1000 };
}

export async function editTimelineComment(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'role' | 'status'> & { userType?: UserType },
  input: {
    entryId: string;
    bodyText: unknown;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<{ entryId: string; projectionVersion: number; updatedAt: string }> {
  const existing = await tx
    .selectFrom('timeline_entries')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.entryId)
    .where('family', '=', 'comment')
    .where('content_state', '=', 'visible')
    .forUpdate()
    .executeTakeFirst();

  if (!existing) {
    throw new OltpDomainError('COMMENT_NOT_FOUND', 404, 'Comment not found');
  }

  await ensureAndLockScope(tx, user.tenantId, existing.item_type, existing.item_id);
  const postLockNow = await readDbClockTimestampInTx(tx);

  // Always re-verify active target item access (`AC-04`) before author/admin check.
  const authz = await verifyActiveTimelineReadAccess(
    tx,
    user,
    existing.item_type,
    existing.item_id,
    { asOf: postLockNow, audience: existing.audience }
  );

  const isAdmin = isTenantAdmin(user);
  if (existing.actor_id !== user.id && !isAdmin) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: cannot edit another user comment');
  }
  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    existing.projection_version !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Comment version conflict: expected v${input.expectedVersion}, current is v${existing.projection_version}`,
      { details: { currentVersion: existing.projection_version } }
    );
  }

  const normalizedBody = normalizePlainCommentBody(input.bodyText);
  const nextVersion = existing.projection_version + 1;
  const now = postLockNow;

  await tx
    .updateTable('timeline_entries')
    .set({
      body_text: normalizedBody,
      projection_version: nextVersion,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', existing.id)
    .execute();

  await sql`
    UPDATE timeline_scopes
       SET projection_epoch = projection_epoch + 1,
           updated_at = ${now}
     WHERE tenant_id = ${user.tenantId}
       AND item_type = ${existing.item_type}
       AND item_id = ${existing.item_id}
  `.execute(tx);

  const operationId = crypto.randomUUID();
  const editScopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: existing.item_type,
    targetId: existing.item_id,
    classification: authz.access.classification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'comment.update',
    targetType: existing.item_type,
    targetId: existing.item_id,
    status: 'allowed',
    scopeSnapshot: editScopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      entryId: existing.id,
      projectionVersion: nextVersion,
      classification: authz.access.classification,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'comment.updated',
      sink: 'retraced',
      scopeSnapshot: editScopeSnapshot,
      payload: {
        itemType: existing.item_type,
        itemId: existing.item_id,
        entryId: existing.id,
        projectionVersion: nextVersion,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    entryId: existing.id,
    projectionVersion: nextVersion,
    updatedAt: now.toISOString(),
  };
}

export async function deleteTimelineComment(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'email' | 'role' | 'status'> & { userType?: UserType },
  input: {
    entryId: string;
    expectedVersion?: number;
    requireExpectedVersion?: boolean;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<{ ok: true; entryId: string; projectionVersion: number }> {
  const existing = await tx
    .selectFrom('timeline_entries')
    .selectAll()
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.entryId)
    .where('family', '=', 'comment')
    .where('content_state', '=', 'visible')
    .forUpdate()
    .executeTakeFirst();

  if (!existing) {
    throw new OltpDomainError('COMMENT_NOT_FOUND', 404, 'Comment not found');
  }

  await ensureAndLockScope(tx, user.tenantId, existing.item_type, existing.item_id);
  const postLockNow = await readDbClockTimestampInTx(tx);

  // Always re-verify active target item access (`AC-04`) before author/admin check.
  const authz = await verifyActiveTimelineReadAccess(
    tx,
    user,
    existing.item_type,
    existing.item_id,
    { asOf: postLockNow, audience: existing.audience }
  );

  const isAdmin = isTenantAdmin(user);
  if (existing.actor_id !== user.id && !isAdmin) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: cannot delete another user comment');
  }
  if (input.requireExpectedVersion && input.expectedVersion === undefined) {
    throw new OltpDomainError('EXPECTED_VERSION_REQUIRED', 400, 'expectedVersion is required');
  }
  if (
    input.expectedVersion !== undefined &&
    existing.projection_version !== input.expectedVersion
  ) {
    throw new OltpDomainError(
      'VERSION_CONFLICT',
      409,
      `Comment version conflict: expected v${input.expectedVersion}, current is v${existing.projection_version}`,
      { details: { currentVersion: existing.projection_version } }
    );
  }

  const nextVersion = existing.projection_version + 1;
  const now = postLockNow;

  await tx
    .updateTable('timeline_entries')
    .set({
      content_state: 'deleted',
      body_text: null,
      changes_json: null,
      summary: '削除されたコメント',
      projection_version: nextVersion,
      updated_at: now,
    })
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', existing.id)
    .execute();

  await sql`
    UPDATE timeline_scopes
       SET projection_epoch = projection_epoch + 1,
           updated_at = ${now}
     WHERE tenant_id = ${user.tenantId}
       AND item_type = ${existing.item_type}
       AND item_id = ${existing.item_id}
  `.execute(tx);

  const operationId = crypto.randomUUID();
  const deleteScopeSnapshot: AuditScopeSnapshot = {
    tenantId: user.tenantId,
    targetType: existing.item_type,
    targetId: existing.item_id,
    classification: authz.access.classification,
    capturedAt: now.toISOString(),
  };

  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'comment.delete',
    targetType: existing.item_type,
    targetId: existing.item_id,
    status: 'allowed',
    scopeSnapshot: deleteScopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      entryId: existing.id,
      projectionVersion: nextVersion,
      classification: authz.access.classification,
    },
  });

  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'comment.deleted',
      sink: 'retraced',
      scopeSnapshot: deleteScopeSnapshot,
      payload: {
        itemType: existing.item_type,
        itemId: existing.item_id,
        entryId: existing.id,
        projectionVersion: nextVersion,
        actorId: user.id,
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    ok: true,
    entryId: existing.id,
    projectionVersion: nextVersion,
  };
}
