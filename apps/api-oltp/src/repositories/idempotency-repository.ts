import crypto from 'node:crypto';
import type { Transaction } from 'kysely';
import type { OltpDatabase } from '../db/types.js';
import { OltpDomainError } from './folder-repository.js';

export interface StoredIdempotencyRecord {
  actor_id: string;
  action: string;
  payload_hash: string;
  result_json: Record<string, unknown>;
}

/**
 * Reads an `operation_idempotency` entry by `(tenant_id, idempotency_key)`.
 * Callers MUST hold `lockIdempotencyKey(tx, tenantId, idempotencyKey)` first
 * in global lock order.
 */
export async function readIdempotencyRecordInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  idempotencyKey: string
): Promise<StoredIdempotencyRecord | undefined> {
  return tx
    .selectFrom('operation_idempotency')
    .select(['actor_id', 'action', 'payload_hash', 'result_json'])
    .where('tenant_id', '=', tenantId)
    .where('idempotency_key', '=', idempotencyKey)
    .executeTakeFirst();
}

/**
 * Fails closed with `409 IDEMPOTENCY_CONFLICT` when an existing idempotency
 * record belongs to a different actor, action, or canonical payload digest.
 */
export function assertIdempotencyRecordMatches(
  existingIdem: Pick<StoredIdempotencyRecord, 'actor_id' | 'action' | 'payload_hash'>,
  expected: {
    actorId: string;
    action: string;
    payloadHash: string;
  }
): void {
  if (existingIdem.actor_id !== expected.actorId) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      'Idempotency key belongs to another actor'
    );
  }
  if (
    existingIdem.action !== expected.action ||
    existingIdem.payload_hash !== expected.payloadHash
  ) {
    throw new OltpDomainError(
      'IDEMPOTENCY_CONFLICT',
      409,
      `Idempotency key reused with different ${expected.action} payload`
    );
  }
}

export async function insertIdempotencyRecordInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    idempotencyKey: string;
    actorId: string;
    operationId?: string;
    action: string;
    payloadHash: string;
    resultJson: Record<string, unknown>;
  }
): Promise<void> {
  await tx
    .insertInto('operation_idempotency')
    .values({
      tenant_id: input.tenantId,
      idempotency_key: input.idempotencyKey,
      actor_id: input.actorId,
      operation_id: input.operationId ?? crypto.randomUUID(),
      action: input.action,
      payload_hash: input.payloadHash,
      result_json: input.resultJson,
    })
    .execute();
}
