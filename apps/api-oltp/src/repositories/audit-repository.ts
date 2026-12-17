import crypto from 'node:crypto';
import { sql, type Kysely, type Transaction } from 'kysely';
import type { PgBoss } from 'pg-boss';
import { withTenantTransaction } from '../db/connection.js';
import type { AuditStatus, OltpDatabase, OutboxStatus } from '../db/types.js';
import type { AuditScopeSnapshot, OutboxBacklogStats, OutboxCapacityPolicy } from '../observability/audit-types.js';
import {
  retracedTargetIdOf,
  type RetracedPublisher,
} from '../observability/retraced-publisher.js';
import {
  sanitizeTelemetryAttributes,
  type SanitizedTelemetryAttributes,
} from '../observability/telemetry-sanitizer.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  getOutboxBacklogStats,
  recordAuditLog,
} from '../outbox/outbox-service.js';
import { formatAccessEpoch } from '../security/accesskit-policy.js';
import type { OltpAuthUser } from './authorization-repository.js';
import { OltpDomainError } from './folder-repository.js';

const AUDIT_VIEWER_ROLES = new Set(['sys_admin', 'sec_admin']);

export interface AuditEventView {
  id: string;
  action: string;
  status: AuditStatus;
  actorId: string | null;
  targetType: string | null;
  targetId: string | null;
  operationId: string | null;
  correlationId: string | null;
  scopeSnapshot: AuditScopeSnapshot;
  metadata: SanitizedTelemetryAttributes;
  deliveryStatus: OutboxStatus | null;
  deliveredRef: string | null;
  createdAt: string;
}

export interface AuditEventsPage {
  events: AuditEventView[];
  nextCursor: string | null;
}

export interface AuditViewerTokenResult {
  token: string;
  expiresAt: string | null;
  ttlSeconds: number | null;
  expiryEnforced: boolean;
  scope: {
    tenantId: string;
    targetType: string | null;
    targetId: string | null;
    retracedTargetId: string | null;
  };
}

interface AuditCursorPayload {
  c: string;
  i: string;
}

function encodeAuditCursor(payload: AuditCursorPayload): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodeAuditCursor(raw: string | undefined): AuditCursorPayload | null {
  if (!raw) return null;
  try {
    const decoded = JSON.parse(
      Buffer.from(raw, 'base64url').toString('utf8')
    ) as Partial<AuditCursorPayload>;
    if (
      typeof decoded.c !== 'string' ||
      typeof decoded.i !== 'string' ||
      Number.isNaN(Date.parse(decoded.c)) ||
      decoded.i.length === 0
    ) {
      return null;
    }
    return { c: decoded.c, i: decoded.i };
  } catch {
    return null;
  }
}

export async function authorizeAuditViewer(
  tx: Transaction<OltpDatabase>,
  user: Pick<OltpAuthUser, 'id' | 'tenantId'>,
  callerExpectedEpoch?: string
): Promise<{ accessEpoch: string; role: string }> {
  const row = await tx
    .selectFrom('users as u')
    .innerJoin('tenants as t', 't.id', 'u.tenant_id')
    .select(['u.id', 'u.status', 'u.role', 'u.user_type', 'u.permission_epoch', 't.authz_epoch'])
    .where('u.tenant_id', '=', user.tenantId)
    .where('u.id', '=', user.id)
    .executeTakeFirst();

  if (
    !row ||
    row.status !== 'active' ||
    row.user_type === 'guest' ||
    !AUDIT_VIEWER_ROLES.has(row.role)
  ) {
    throw new OltpDomainError(
      'AUDIT_ACCESS_DENIED',
      403,
      'Audit access requires an active non-guest sec_admin or sys_admin role'
    );
  }

  const accessEpoch = formatAccessEpoch(row.authz_epoch, row.permission_epoch);
  if (callerExpectedEpoch !== undefined && callerExpectedEpoch !== accessEpoch) {
    throw new OltpDomainError(
      'STALE_CONTEXT',
      409,
      'Access context epoch has changed; refresh before retrying'
    );
  }

  return { accessEpoch, role: row.role };
}

function normalizeScopeSnapshot(
  tenantId: string,
  raw: unknown,
  fallbackType: string | null,
  fallbackId: string | null,
  createdAtIso: string
): AuditScopeSnapshot {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const targetType =
    typeof obj.targetType === 'string' && obj.targetType.length > 0
      ? obj.targetType
      : (fallbackType ?? 'tenant');
  const targetId =
    typeof obj.targetId === 'string' && obj.targetId.length > 0
      ? obj.targetId
      : (fallbackId ?? tenantId);
  const capturedAt =
    typeof obj.capturedAt === 'string' && obj.capturedAt.length > 0
      ? obj.capturedAt
      : createdAtIso;

  return {
    tenantId,
    targetType,
    targetId,
    ...(typeof obj.classification === 'string' ? { classification: obj.classification } : {}),
    ...(obj.parentId === null || typeof obj.parentId === 'string'
      ? { parentId: obj.parentId }
      : {}),
    capturedAt,
  };
}

export async function listAuthorizedAuditEvents(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    action?: string;
    targetType?: string;
    targetId?: string;
    classification?: string;
    limit?: number;
    cursor?: AuditCursorPayload | null;
  }
): Promise<AuditEventsPage> {
  const limit = Math.min(200, Math.max(1, params.limit ?? 50));

  return withTenantTransaction(db, params.user.tenantId, async (tx) => {
    await authorizeAuditViewer(tx, params.user, params.callerExpectedEpoch);

    const filters = [sql`al.tenant_id = ${params.user.tenantId}`];
    if (params.action) {
      filters.push(sql`al.action = ${params.action}`);
    }
    if (params.targetType) {
      filters.push(
        sql`COALESCE(al.scope_snapshot_json->>'targetType', al.target_type, 'tenant') = ${params.targetType}`
      );
    }
    if (params.targetId) {
      filters.push(
        sql`COALESCE(al.scope_snapshot_json->>'targetId', al.target_id, al.tenant_id) = ${params.targetId}`
      );
    }
    if (params.classification) {
      filters.push(
        sql`al.scope_snapshot_json->>'classification' = ${params.classification}`
      );
    }
    if (params.cursor) {
      filters.push(
        sql`(al.created_at < ${params.cursor.c}::timestamptz OR (al.created_at = ${params.cursor.c}::timestamptz AND al.id < ${params.cursor.i}))`
      );
    }

    const whereClause = sql.join(filters, sql` AND `);

    // Query immutable audit_logs + outbox delivery metadata only; never join mutable
    // files/folders so deleting or moving a target never widens audit scope.
    const res = await sql<{
      id: string;
      action: string;
      status: AuditStatus;
      actor_id: string | null;
      target_type: string | null;
      target_id: string | null;
      operation_id: string | null;
      correlation_id: string | null;
      scope_snapshot_json: Record<string, unknown> | null;
      metadata_json: Record<string, unknown> | null;
      delivery_status: OutboxStatus | null;
      delivered_ref: string | null;
      created_at_cursor: string;
      created_at: Date | string;
    }>`
      SELECT al.id,
             al.action,
             al.status,
             al.actor_id,
             al.target_type,
             al.target_id,
             al.operation_id,
             al.correlation_id,
             al.scope_snapshot_json,
             al.metadata_json,
             oe.status AS delivery_status,
             oe.delivered_ref,
             to_char(al.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_cursor,
             al.created_at
        FROM audit_logs al
        LEFT JOIN outbox_events oe
          ON oe.tenant_id = al.tenant_id
         AND oe.operation_id = al.operation_id
         AND oe.sink = 'retraced'
       WHERE ${whereClause}
       ORDER BY al.created_at DESC, al.id DESC
       LIMIT ${limit + 1}
    `.execute(tx);

    const hasMore = res.rows.length > limit;
    const pageRows = hasMore ? res.rows.slice(0, limit) : res.rows;

    const events: AuditEventView[] = pageRows.map((row) => {
      const createdAtIso =
        row.created_at instanceof Date
          ? row.created_at.toISOString()
          : new Date(row.created_at).toISOString();
      const scopeSnapshot = normalizeScopeSnapshot(
        params.user.tenantId,
        row.scope_snapshot_json,
        row.target_type,
        row.target_id,
        createdAtIso
      );

      return {
        id: row.id,
        action: row.action,
        status: row.status,
        actorId: row.actor_id,
        targetType: scopeSnapshot.targetType,
        targetId: scopeSnapshot.targetId,
        operationId: row.operation_id,
        correlationId: row.correlation_id,
        scopeSnapshot,
        metadata: sanitizeTelemetryAttributes(row.metadata_json),
        deliveryStatus: row.delivery_status,
        deliveredRef: row.delivered_ref,
        createdAt: createdAtIso,
      };
    });

    const lastRow = pageRows.at(-1);
    const nextCursor =
      hasMore && lastRow
        ? encodeAuditCursor({ c: lastRow.created_at_cursor, i: lastRow.id })
        : null;

    return { events, nextCursor };
  });
}

export async function issueAuthorizedRetracedViewerToken(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    targetType?: string;
    targetId?: string;
    ttlSeconds?: number;
    retracedPublisher?: RetracedPublisher;
    correlationId?: string;
    boss?: PgBoss;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<AuditViewerTokenResult> {
  const hasType = Boolean(params.targetType);
  const hasId = Boolean(params.targetId);
  if (hasType !== hasId) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      'targetType and targetId must be provided together'
    );
  }

  const requestedTtlSeconds =
    params.ttlSeconds !== undefined
      ? Math.min(300, Math.max(30, Math.floor(params.ttlSeconds)))
      : undefined;

  await withTenantTransaction(db, params.user.tenantId, async (tx) => {
    await authorizeAuditViewer(tx, params.user, params.callerExpectedEpoch);
    await assertAuditCapacityAvailable(
      tx,
      params.user.tenantId,
      params.auditCapacityPolicy,
      'retraced'
    );
  });

  if (!params.retracedPublisher) {
    throw new OltpDomainError(
      'RETRACED_UNAVAILABLE',
      503,
      'Retraced publisher is not configured'
    );
  }

  let issued;
  try {
    issued = await params.retracedPublisher.issueViewerToken({
      tenantId: params.user.tenantId,
      actorId: params.user.id,
      targetType: params.targetType,
      targetId: params.targetId,
      ttlSeconds: requestedTtlSeconds,
    });
  } catch {
    throw new OltpDomainError(
      'RETRACED_UNAVAILABLE',
      503,
      'Failed to issue Retraced viewer token'
    );
  }

  if (
    requestedTtlSeconds !== undefined &&
    (!issued.expiryEnforced ||
      issued.ttlSeconds === null ||
      issued.ttlSeconds > requestedTtlSeconds)
  ) {
    throw new OltpDomainError(
      'UNENFORCED_TOKEN_TTL',
      422,
      'Retraced token issuer did not enforce the requested expiration lifetime'
    );
  }

  const operationId = crypto.randomUUID();
  const scopedTargetType = params.targetType ?? 'tenant';
  const scopedTargetId = params.targetId ?? params.user.tenantId;
  const scopeSnapshot: AuditScopeSnapshot = {
    tenantId: params.user.tenantId,
    targetType: scopedTargetType,
    targetId: scopedTargetId,
    capturedAt: new Date().toISOString(),
  };

  await withTenantTransaction(db, params.user.tenantId, async (tx) => {
    await authorizeAuditViewer(tx, params.user, params.callerExpectedEpoch);
    await recordAuditLog(tx, {
      tenantId: params.user.tenantId,
      operationId,
      actorId: params.user.id,
      actorEmail: params.user.email,
      action: 'audit.viewer_token.issue',
      targetType: scopedTargetType,
      targetId: scopedTargetId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: params.correlationId ?? null,
      metadata: {
        ttlSeconds: issued.ttlSeconds ?? null,
        expiryEnforced: issued.expiryEnforced,
        scoped: Boolean(params.targetType && params.targetId),
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: params.user.tenantId,
        operationId,
        eventType: 'audit.viewer_token.issue',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          targetType: scopedTargetType,
          targetId: scopedTargetId,
          actorId: params.user.id,
          ttlSeconds: issued.ttlSeconds ?? null,
          expiryEnforced: issued.expiryEnforced,
        },
      },
      params.boss,
      { capacityPolicy: params.auditCapacityPolicy }
    );
  });

  const retracedTargetId =
    params.targetType && params.targetId
      ? retracedTargetIdOf({
          tenantId: params.user.tenantId,
          targetType: params.targetType,
          targetId: params.targetId,
        })
      : null;

  return {
    token: issued.token,
    expiresAt: issued.expiresAt,
    ttlSeconds: issued.ttlSeconds,
    expiryEnforced: issued.expiryEnforced,
    scope: {
      tenantId: params.user.tenantId,
      targetType: params.targetType ?? null,
      targetId: params.targetId ?? null,
      retracedTargetId,
    },
  };
}

export async function getAuthorizedAuditBacklog(
  db: Kysely<OltpDatabase>,
  params: {
    user: OltpAuthUser;
    callerExpectedEpoch?: string;
    capacityPolicy?: Partial<OutboxCapacityPolicy>;
  }
): Promise<OutboxBacklogStats> {
  return withTenantTransaction(db, params.user.tenantId, async (tx) => {
    await authorizeAuditViewer(tx, params.user, params.callerExpectedEpoch);
    return getOutboxBacklogStats(tx, params.user.tenantId, {
      sink: 'retraced',
      policy: params.capacityPolicy,
    });
  });
}
