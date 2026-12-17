import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Transaction } from 'kysely';
import { kyselyTxAsBossDb } from '../db/connection.js';
import type { AuditStatus, OltpDatabase, OutboxEventRow } from '../db/types.js';

export const OLTP_OUTBOX_QUEUE = 'oltp.outbox.dispatch';

export interface EnqueueOutboxInput {
  tenantId: string;
  operationId: string;
  eventType: string;
  sink: string;
  payload: Record<string, unknown>;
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
}

export async function recordAuditLog(
  tx: Transaction<OltpDatabase>,
  input: AuditLogInput
): Promise<string> {
  const id = input.id ?? crypto.randomUUID();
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
    })
    .execute();
  return id;
}

/**
 * Persist a durable outbox event inside the caller's Kysely transaction and,
 * when `boss` is provided, atomically enqueue a `pg-boss` dispatch job using the
 * exact same transaction connection (`kyselyTxAsBossDb(tx)`).
 */
export async function enqueueOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: EnqueueOutboxInput,
  boss?: PgBoss
): Promise<{ outboxEventId: string; bossJobId: string | null }> {
  const outboxEventId = crypto.randomUUID();
  const maxAttempts = Math.max(1, input.maxAttempts ?? 5);

  await tx
    .insertInto('outbox_events')
    .values({
      id: outboxEventId,
      tenant_id: input.tenantId,
      operation_id: input.operationId,
      event_type: input.eventType,
      sink: input.sink,
      payload_json: input.payload,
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
  }
): Promise<boolean> {
  const res = await tx
    .updateTable('outbox_events')
    .set({
      status: 'delivered',
      lease_token: null,
      lease_expires_at: null,
      delivered_at: new Date(),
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
 * worker. Moves to `dead_letter` when `attempts >= max_attempts`.
 */
export async function failOutboxEvent(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    eventId: string;
    leaseToken: string;
    errorMessage: string;
    retryBackoffMs?: number;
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

  const deadLettered = row.attempts >= row.max_attempts;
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
