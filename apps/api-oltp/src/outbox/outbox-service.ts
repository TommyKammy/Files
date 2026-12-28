import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Kysely, type Transaction } from 'kysely';
import { kyselyTxAsBossDb, withTenantTransaction } from '../db/connection.js';
import type { AuditStatus, OltpDatabase, OutboxEventRow } from '../db/types.js';
import {
  MAX_AUDIT_TARGET_IDS,
  sanitizeDenialReasonCode,
  validateTargetId,
  type DenialOperationKind,
} from '../security/denial-audit.js';
import {
  AuditCapacityExceededError,
  DEFAULT_OUTBOX_CAPACITY_POLICY,
  type AuditScopeSnapshot,
  type OutboxBacklogStats,
  type OutboxCapacityPolicy,
  type OutboxHaltReason,
} from '../observability/audit-types.js';

export {
  AuditCapacityExceededError,
  DEFAULT_OUTBOX_CAPACITY_POLICY,
  type AuditScopeSnapshot,
  type OutboxBacklogStats,
  type OutboxCapacityPolicy,
  type OutboxHaltReason,
};

export const OLTP_OUTBOX_QUEUE = 'oltp.outbox.dispatch';

export interface EnqueueOutboxInput {
  tenantId: string;
  operationId: string;
  eventType: string;
  sink: string;
  payload: Record<string, unknown>;
  scopeSnapshot?: AuditScopeSnapshot;
  maxAttempts?: number;
  availableAt?: Date;
}

export interface AuditLogInput {
  id?: string;
  tenantId: string;
  operationId?: string | null;
  actorId: string | null;
  actorEmail?: string | null;
  actorIp?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  status?: AuditStatus;
  metadata?: Record<string, unknown>;
  scopeSnapshot?: AuditScopeSnapshot;
  correlationId?: string | null;
}

export async function recordAuditLog(
  tx: Transaction<OltpDatabase>,
  input: AuditLogInput
): Promise<string> {
  const id = input.id ?? crypto.randomUUID();
  const scopeSnapshot: AuditScopeSnapshot = input.scopeSnapshot ?? {
    tenantId: input.tenantId,
    targetType: input.targetType ?? 'tenant',
    targetId: input.targetId ?? input.tenantId,
    capturedAt: new Date().toISOString(),
  };

  await tx
    .insertInto('audit_logs')
    .values({
      id,
      tenant_id: input.tenantId,
      operation_id: input.operationId ?? null,
      actor_id: input.actorId,
      actor_email: input.actorEmail ?? null,
      actor_ip: input.actorIp ?? null,
      action: input.action,
      target_type: input.targetType ?? null,
      target_id: input.targetId ?? null,
      status: input.status ?? 'allowed',
      metadata_json: input.metadata ?? {},
      scope_snapshot_json: { ...scopeSnapshot },
      correlation_id: input.correlationId ?? null,
    })
    .execute();
  return id;
}

export class FieldWriteDeniedError extends Error {
  readonly code = 'FORBIDDEN';
  readonly status = 403 as const;
  readonly deniedFields: readonly string[];
  readonly requestedFields: readonly string[];
  readonly requiredCapabilities: readonly string[];
  readonly targetType: string;
  readonly targetId: string;
  readonly action: string;
  readonly reason: string;

  constructor(params: {
    action: string;
    targetType: string;
    targetId: string;
    deniedFields: readonly string[];
    requestedFields: readonly string[];
    requiredCapabilities: readonly string[];
    reason: string;
    message: string;
  }) {
    super(params.message);
    this.name = 'FieldWriteDeniedError';
    this.action = params.action;
    this.targetType = params.targetType;
    this.targetId = params.targetId;
    this.deniedFields = [...params.deniedFields];
    this.requestedFields = [...params.requestedFields];
    this.requiredCapabilities = [...params.requiredCapabilities];
    this.reason = params.reason;
  }
}

/**
 * Records a persistent `blocked` audit entry for unauthorized/mixed field writes
 * in an INDEPENDENT transaction so caller transaction rollback never erases the
 * refusal record (`C-05d` / Issue #49). Never stores submitted field values.
 */
export async function recordFieldWriteDeniedAudit(
  db: Kysely<OltpDatabase>,
  params: {
    tenantId: string;
    actorId: string | null;
    actorEmail?: string | null;
    actorIp?: string | null;
    action: string;
    targetType: string;
    targetId: string;
    deniedFields: readonly string[];
    requestedFields: readonly string[];
    requiredCapabilities?: readonly string[];
    reason: string;
    correlationId?: string | null;
  }
): Promise<string> {
  const sanitizeFieldName = (name: string) =>
    name.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 64);
  const deniedFields = [...new Set(params.deniedFields.map(sanitizeFieldName))].slice(0, 50);
  const requestedFields = [...new Set(params.requestedFields.map(sanitizeFieldName))].slice(0, 50);
  const requiredCapabilities = params.requiredCapabilities
    ? [...new Set(params.requiredCapabilities.map(sanitizeFieldName))].slice(0, 20)
    : undefined;
  return withTenantTransaction(db, params.tenantId, (tx) =>
    recordAuditLog(tx, {
      tenantId: params.tenantId,
      actorId: params.actorId,
      actorEmail: params.actorEmail ?? null,
      actorIp: params.actorIp ?? null,
      action: params.action,
      targetType: params.targetType,
      targetId: params.targetId,
      status: 'blocked',
      correlationId: params.correlationId ?? null,
      metadata: {
        deniedFields,
        requestedFields,
        ...(requiredCapabilities && requiredCapabilities.length > 0
          ? { requiredCapabilities }
          : {}),
        reason: params.reason,
      },
    })
  );
}

/**
 * Records a persistent `blocked` authorization/access denial audit entry in an
 * INDEPENDENT tenant transaction so caller transaction rollback never erases the
 * refusal record (`C-06c` / Issue #45). Validates target IDs strictly and never
 * stores raw submitted values or secrets.
 */
export async function recordAuthorizationDeniedAudit(
  db: Kysely<OltpDatabase>,
  params: {
    tenantId: string;
    actorId: string | null;
    actorEmail?: string | null;
    actorIp?: string | null;
    action: string;
    operationKind: DenialOperationKind;
    targetType: string;
    targetId?: string | null;
    targetIds?: readonly string[];
    reason: string;
    routeTemplate?: string;
    correlationId?: string | null;
    extraMetadata?: Record<string, unknown>;
  }
): Promise<string> {
  const validatedIds: string[] = [];
  const seen = new Set<string>();
  const pushValid = (raw: unknown) => {
    const valid = validateTargetId(raw);
    if (valid && !seen.has(valid) && validatedIds.length < MAX_AUDIT_TARGET_IDS) {
      seen.add(valid);
      validatedIds.push(valid);
    }
  };
  if (params.targetId) pushValid(params.targetId);
  if (params.targetIds) {
    for (const rawId of params.targetIds) {
      pushValid(rawId);
    }
  }
  const primaryTargetId = validatedIds[0] ?? null;
  const safeReason = sanitizeDenialReasonCode(params.reason, 'FORBIDDEN');
  const metadata: Record<string, unknown> = {
    operationKind: params.operationKind,
    reason: safeReason,
  };
  if (params.routeTemplate) {
    metadata.routeTemplate = params.routeTemplate.slice(0, 160);
  }
  if (validatedIds.length > 0) {
    metadata.targetIds = validatedIds;
  }
  if (params.extraMetadata) {
    for (const [k, v] of Object.entries(params.extraMetadata)) {
      if (k in metadata) continue;
      if (typeof v === 'string') {
        const clean = v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 64);
        metadata[k] = clean;
      } else if (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) {
        metadata[k] = v;
      }
    }
  }
  return withTenantTransaction(db, params.tenantId, (tx) =>
    recordAuditLog(tx, {
      tenantId: params.tenantId,
      actorId: params.actorId,
      actorEmail: params.actorEmail ?? null,
      actorIp: params.actorIp ?? null,
      action: params.action,
      targetType: params.targetType,
      targetId: primaryTargetId,
      status: 'blocked',
      correlationId: params.correlationId ?? null,
      metadata,
    })
  );
}

export async function getOutboxBacklogStats(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  options?: { sink?: string; policy?: Partial<OutboxCapacityPolicy> }
): Promise<OutboxBacklogStats> {
  const sink = options?.sink ?? 'retraced';
  const policy: OutboxCapacityPolicy = {
    ...DEFAULT_OUTBOX_CAPACITY_POLICY,
    ...options?.policy,
  };

  const sinkFilter = options?.sink ? sql`AND sink = ${options.sink}` : sql``;
  const res = await sql<{
    pending_count: string;
    processing_count: string;
    dead_letter_count: string;
    oldest_pending_at: Date | string | null;
    oldest_pending_age_ms: string | null;
  }>`
    SELECT
      COUNT(*) FILTER (WHERE status = 'pending')::text AS pending_count,
      COUNT(*) FILTER (WHERE status = 'processing')::text AS processing_count,
      COUNT(*) FILTER (WHERE status = 'dead_letter')::text AS dead_letter_count,
      MIN(created_at) FILTER (WHERE status IN ('pending', 'processing')) AS oldest_pending_at,
      FLOOR(
        GREATEST(
          0,
          COALESCE(
            EXTRACT(
              EPOCH FROM (now() - MIN(created_at) FILTER (WHERE status IN ('pending', 'processing')))
            ) * 1000,
            0
          )
        )
      )::text AS oldest_pending_age_ms
    FROM outbox_events
    WHERE tenant_id = ${tenantId}
      ${sinkFilter}
      AND status IN ('pending', 'processing', 'dead_letter')
  `.execute(tx);

  const row = res.rows[0];
  const pendingCount = Number(row?.pending_count ?? 0);
  const processingCount = Number(row?.processing_count ?? 0);
  const deadLetterCount = Number(row?.dead_letter_count ?? 0);
  const oldestPendingAgeMs = Number(row?.oldest_pending_age_ms ?? 0);
  const oldestRaw = row?.oldest_pending_at ?? null;
  const oldestPendingAt =
    oldestRaw instanceof Date
      ? oldestRaw.toISOString()
      : typeof oldestRaw === 'string'
        ? new Date(oldestRaw).toISOString()
        : null;

  const totalOpen = pendingCount + processingCount;
  let haltReason: OutboxHaltReason | null = null;
  if (totalOpen >= policy.maxPendingCount) {
    haltReason = 'pending_limit';
  } else if (deadLetterCount >= policy.maxDeadLetterCount) {
    haltReason = 'dead_letter_limit';
  } else if (totalOpen > 0 && oldestPendingAgeMs >= policy.maxOldestPendingAgeMs) {
    haltReason = 'age_limit';
  }

  return {
    tenantId,
    sink,
    pendingCount,
    processingCount,
    deadLetterCount,
    oldestPendingAt,
    oldestPendingAgeMs,
    capacityExceeded: haltReason !== null,
    haltReason,
  };
}

export interface SinkOutboxBacklogSummary {
  sink: string;
  pendingCount: number;
  processingCount: number;
  deadLetterCount: number;
  oldestPendingAgeMs: number;
}

/**
 * Reads aggregate sink-wide outbox backlog counts (including `dead_letter`)
 * across all tenants via the `SECURITY DEFINER` summary function, without
 * leaking tenant identifiers or row payloads.
 */
export async function getSinkOutboxBacklogSummary(
  db: Kysely<OltpDatabase>
): Promise<SinkOutboxBacklogSummary[]> {
  const res = await sql<{
    sink: string;
    pending_count: string;
    processing_count: string;
    dead_letter_count: string;
    oldest_pending_age_ms: string;
  }>`
    SELECT sink,
           pending_count::text AS pending_count,
           processing_count::text AS processing_count,
           dead_letter_count::text AS dead_letter_count,
           oldest_pending_age_ms::text AS oldest_pending_age_ms
      FROM public.get_outbox_sink_backlog_summary()
  `.execute(db);

  return res.rows.map((row) => ({
    sink: row.sink,
    pendingCount: Number(row.pending_count ?? 0),
    processingCount: Number(row.processing_count ?? 0),
    deadLetterCount: Number(row.dead_letter_count ?? 0),
    oldestPendingAgeMs: Number(row.oldest_pending_age_ms ?? 0),
  }));
}

export async function assertAuditCapacityAvailable(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  policy?: Partial<OutboxCapacityPolicy>,
  sink = 'retraced'
): Promise<OutboxBacklogStats> {
  const resolved: OutboxCapacityPolicy = {
    ...DEFAULT_OUTBOX_CAPACITY_POLICY,
    ...policy,
  };
  const stats = await getOutboxBacklogStats(tx, tenantId, { sink, policy: resolved });
  if (resolved.enforceWriteHalt && stats.capacityExceeded && stats.haltReason) {
    throw new AuditCapacityExceededError(stats.haltReason, stats);
  }
  return stats;
}

/**
 * Persist a durable outbox event inside the caller's Kysely transaction and,
 * when `boss` is provided, atomically enqueue a `pg-boss` dispatch job using the
 * exact same transaction connection (`kyselyTxAsBossDb(tx)`).
 */
export async function enqueueOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: EnqueueOutboxInput,
  boss?: PgBoss,
  options?: { capacityPolicy?: Partial<OutboxCapacityPolicy> }
): Promise<{ outboxEventId: string; bossJobId: string | null }> {
  if (input.sink === 'retraced') {
    await assertAuditCapacityAvailable(
      tx,
      input.tenantId,
      options?.capacityPolicy,
      'retraced'
    );
  }

  const outboxEventId = crypto.randomUUID();
  const maxAttempts = Math.max(1, input.maxAttempts ?? 5);
  const scopeSnapshot: AuditScopeSnapshot = input.scopeSnapshot ?? {
    tenantId: input.tenantId,
    targetType:
      typeof input.payload.targetType === 'string'
        ? input.payload.targetType
        : typeof input.payload.folderId === 'string'
          ? 'folder'
          : 'tenant',
    targetId:
      typeof input.payload.targetId === 'string'
        ? input.payload.targetId
        : typeof input.payload.folderId === 'string'
          ? input.payload.folderId
          : input.tenantId,
    capturedAt: new Date().toISOString(),
  };

  await tx
    .insertInto('outbox_events')
    .values({
      id: outboxEventId,
      tenant_id: input.tenantId,
      operation_id: input.operationId,
      event_type: input.eventType,
      sink: input.sink,
      payload_json: input.payload,
      scope_snapshot_json: { ...scopeSnapshot },
      status: 'pending',
      attempts: 0,
      max_attempts: maxAttempts,
      available_at: input.availableAt ?? sql`now()`,
    })
    .execute();

  let bossJobId: string | null = null;
  if (boss) {
    bossJobId = await boss.send(
      OLTP_OUTBOX_QUEUE,
      {
        tenantId: input.tenantId,
        outboxEventId,
        operationId: input.operationId,
        sink: input.sink,
      },
      {
        db: kyselyTxAsBossDb(tx),
        singletonKey: `${outboxEventId}:attempt:0`,
        retryLimit: 3,
        expireInSeconds: 60,
      }
    );
  }

  return { outboxEventId, bossJobId };
}

export interface ClaimedOutboxEvent {
  event: OutboxEventRow;
  leaseToken: string;
}

/**
 * Claim the next runnable outbox event (either `pending` past `available_at`, or
 * `processing` with an expired lease) using `FOR UPDATE SKIP LOCKED` and issue a
 * fresh fencing `lease_token`.
 */
export async function claimOutboxEvent(
  tx: Transaction<OltpDatabase>,
  options: {
    tenantId: string;
    eventId?: string;
    sink?: string;
    leaseMs?: number;
  }
): Promise<ClaimedOutboxEvent | null> {
  const leaseMs = Math.max(100, options.leaseMs ?? 30_000);
  const leaseToken = crypto.randomUUID();
  const eventFilter = options.eventId ? sql`AND id = ${options.eventId}` : sql``;
  const sinkFilter = options.sink ? sql`AND sink = ${options.sink}` : sql``;

  const selectRes = await sql<OutboxEventRow>`
    SELECT *
      FROM outbox_events
     WHERE tenant_id = ${options.tenantId}
       ${eventFilter}
       ${sinkFilter}
       AND (
         (status = 'pending' AND available_at <= now())
         OR (status = 'processing' AND lease_expires_at IS NOT NULL AND lease_expires_at < now())
       )
     ORDER BY created_at ASC, id ASC
     LIMIT 1
     FOR UPDATE SKIP LOCKED
  `.execute(tx);

  const candidate = selectRes.rows[0];
  if (!candidate) {
    return null;
  }

  const updateRes = await sql<OutboxEventRow>`
    UPDATE outbox_events
       SET status = 'processing',
           attempts = attempts + 1,
           lease_token = ${leaseToken},
           lease_expires_at = now() + (${leaseMs}::text || ' milliseconds')::interval
     WHERE tenant_id = ${options.tenantId}
       AND id = ${candidate.id}
    RETURNING *
  `.execute(tx);

  const updated = updateRes.rows[0];
  return updated ? { event: updated, leaseToken } : null;
}

/**
 * Fencing completion: succeeds ONLY when `lease_token` matches the currently held
 * `processing` lease, rejecting stale workers after lease expiry (`AC-24`).
 */
export async function completeOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    eventId: string;
    leaseToken: string;
    deliveredRef?: string | null;
  }
): Promise<boolean> {
  const res = await tx
    .updateTable('outbox_events')
    .set({
      status: 'delivered',
      lease_token: null,
      lease_expires_at: null,
      delivered_at: new Date(),
      delivered_ref: input.deliveredRef ?? null,
      last_error: null,
    })
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', input.eventId)
    .where('status', '=', 'processing')
    .where('lease_token', '=', input.leaseToken)
    .returning('id')
    .executeTakeFirst();

  return Boolean(res);
}

/**
 * Fencing failure handler: returns `false` if lease was already stolen by a newer
 * worker. Moves to `dead_letter` when `attempts >= max_attempts` or `deadLetterImmediately`.
 */
export async function failOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    eventId: string;
    leaseToken: string;
    errorMessage: string;
    retryBackoffMs?: number;
    deadLetterImmediately?: boolean;
  }
): Promise<{ applied: boolean; deadLettered: boolean }> {
  const row = await tx
    .selectFrom('outbox_events')
    .select(['id', 'attempts', 'max_attempts', 'status', 'lease_token'])
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', input.eventId)
    .forUpdate()
    .executeTakeFirst();

  if (!row || row.status !== 'processing' || row.lease_token !== input.leaseToken) {
    return { applied: false, deadLettered: false };
  }

  const deadLettered = Boolean(input.deadLetterImmediately) || row.attempts >= row.max_attempts;
  const backoffMs = Math.max(0, input.retryBackoffMs ?? 1_000);

  await sql`
    UPDATE outbox_events
       SET status = ${deadLettered ? 'dead_letter' : 'pending'},
           lease_token = NULL,
           lease_expires_at = NULL,
           available_at = now() + (${backoffMs}::text || ' milliseconds')::interval,
           last_error = ${input.errorMessage.slice(0, 500)}
     WHERE tenant_id = ${input.tenantId}
       AND id = ${input.eventId}
       AND lease_token = ${input.leaseToken}
  `.execute(tx);

  return { applied: true, deadLettered };
}

/**
 * Releases an in-flight claimed event back to `pending` when a worker stops gracefully
 * before delivery completes, avoiding false dead-lettering or wasted attempts.
 */
export async function releaseOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    eventId: string;
    leaseToken: string;
  }
): Promise<boolean> {
  const res = await sql<{ id: string }>`
    UPDATE outbox_events
       SET status = 'pending',
           attempts = GREATEST(0, attempts - 1),
           lease_token = NULL,
           lease_expires_at = NULL
     WHERE tenant_id = ${input.tenantId}
       AND id = ${input.eventId}
       AND status = 'processing'
       AND lease_token = ${input.leaseToken}
    RETURNING id
  `.execute(tx);

  return res.rows.length > 0;
}

/**
 * Isolated DLQ redrive: moves a dead-lettered event back to `pending` and audits
 * the redrive action with actor identity (`DAT-04` / `AC-24`).
 */
export async function redriveDeadLetterEvent(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    eventId: string;
    actorId: string;
  },
  boss?: PgBoss
): Promise<boolean> {
  const updated = await tx
    .updateTable('outbox_events')
    .set({
      status: 'pending',
      attempts: 0,
      lease_token: null,
      lease_expires_at: null,
      available_at: new Date(),
      last_error: null,
    })
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', input.eventId)
    .where('status', '=', 'dead_letter')
    .returning('id')
    .executeTakeFirst();

  if (!updated) {
    return false;
  }

  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    actorId: input.actorId,
    action: 'outbox.redrive',
    targetType: 'outbox_event',
    targetId: input.eventId,
    status: 'allowed',
    metadata: { redrivenBy: input.actorId },
  });

  if (boss) {
    await boss.send(
      OLTP_OUTBOX_QUEUE,
      {
        tenantId: input.tenantId,
        outboxEventId: input.eventId,
      },
      {
        db: kyselyTxAsBossDb(tx),
        singletonKey: `${input.eventId}:redrive:${crypto.randomUUID()}`,
        retryLimit: 3,
        expireInSeconds: 60,
      }
    );
  }

  return true;
}
