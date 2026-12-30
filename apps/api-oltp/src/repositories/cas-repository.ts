import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Kysely, type Transaction } from 'kysely';
import { kyselyTxAsBossDb, withTenantTransaction } from '../db/connection.js';
import type { OltpDatabase } from '../db/types.js';
import { can, isTenantAdmin, type ClassificationLabel } from '../domain/capabilities.js';
import {
  buildCasBlobObjectKey,
  computeDeduplicationStats,
  DEFAULT_CAS_GC_GRACE_SECONDS,
  normalizeCasSha256,
  OLTP_CAS_GC_QUEUE,
} from '../domain/cas.js';
import {
  assertAuditCapacityAvailable,
  enqueueOutboxEvent,
  recordAuditLog,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import {
  filePreviewAuthorizedSql,
  folderHasNoDeletedAncestorSql,
  permissionNotExpiredSql,
  readDbClockTimestampInTx,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import {
  lockTenantFolderHierarchy,
  lockTenantSyncFeed,
  OltpDomainError,
} from './folder-repository.js';
import {
  checkPurgeProtectionInTx,
  formatPurgeProtectionMessage,
  type PurgeProtectionResult,
} from './legal-hold-repository.js';
import type { NoteAttachmentStore, SyncObjectStore } from './sync-object-store.js';

export const MAX_TOMBSTONE_DELETE_ATTEMPTS = 10;
export const MAX_DUPLICATE_FILES_PER_GROUP = 50;
export const DEFAULT_PREWRITE_LEASE_MS = 15 * 60_000;
const DEFAULT_TOMBSTONE_LEASE_MS = 60_000;

function sha256EqualsConstantTime(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), 'utf8');
  const bufB = Buffer.from(b.toLowerCase(), 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Checks whether a CAS `object_key` is committed in `storage_blobs`.
 * Used by outer post-transaction `catch` handlers on ambiguous `COMMIT` errors
 * to avoid deleting a live committed shared CAS blob.
 */
export async function isCasBlobCommittedInDb(
  db: Kysely<OltpDatabase>,
  tenantId: string,
  objectKey: string
): Promise<boolean> {
  const row = await withTenantTransaction(db, tenantId, (tx) =>
    tx
      .selectFrom('storage_blobs')
      .select('sha256')
      .where('tenant_id', '=', tenantId)
      .where('object_key', '=', objectKey)
      .executeTakeFirst()
  );
  return Boolean(row);
}

export interface RegisterCasBlobResult {
  objectKey: string;
  blobSha256: string;
  deduplicated: boolean;
  /** Set ONLY when this call newly registered the winning blob row and wrote the object. */
  newlyWrittenObjectKey?: string;
  /** Set ONLY when a concurrent upload won the race or a pre-written candidate hit an existing blob. */
  orphanObjectKey?: string;
}

export type RegisterPrewrittenCasBlobResult =
  | { status: 'needs_prewrite' }
  | ({ status: 'ok' } & RegisterCasBlobResult);

/**
 * Reserves a crash-safe deletion lease in `storage_blob_deletions` BEFORE writing an object
 * outside PostgreSQL transactions (`C-07a` / Issue #44).
 *
 * While the upload is in flight, `status = 'processing'` with `lease_expires_at` prevents
 * `CasGcWorker` from deleting the object prematurely. If the process crashes or abandons the
 * upload, the expired lease becomes reclaimable by `drainStorageBlobDeletions`.
 */
export async function reservePrewriteBlobDeletionInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    storeKind: 'sync' | 'note_attachment';
    sha256: string;
    objectKey: string;
    sizeBytes: number;
    leaseToken: string;
    leaseMs?: number;
  },
  boss?: PgBoss
): Promise<string> {
  const safeSha = normalizeCasSha256(input.sha256);
  const leaseMs = Math.max(1_000, Math.floor(input.leaseMs ?? DEFAULT_PREWRITE_LEASE_MS));
  const id = crypto.randomUUID();
  await sql`
    INSERT INTO storage_blob_deletions (
      id, tenant_id, store_kind, sha256, object_key, size_bytes,
      status, attempts, lease_token, lease_expires_at, last_error, deleted_at
    )
    VALUES (
      ${id},
      ${input.tenantId},
      ${input.storeKind},
      ${safeSha},
      ${input.objectKey},
      ${String(input.sizeBytes)},
      'processing',
      0,
      ${input.leaseToken},
      now() + (${String(leaseMs)} || ' milliseconds')::interval,
      NULL,
      NULL
    )
  `.execute(tx);
  if (boss) {
    // Schedule a durable GC job aligned with lease expiry in the same transaction so
    // an abrupt process crash between Phase 2 PUT and Phase 3 commit always gets swept.
    await boss.send(
      OLTP_CAS_GC_QUEUE,
      { tenantId: input.tenantId },
      {
        db: kyselyTxAsBossDb(tx),
        startAfter: Math.ceil(leaseMs / 1000) + 5,
        singletonKey: `cas-gc-prewrite:${input.tenantId}:${id}`,
        retryLimit: 3,
        expireInSeconds: 120,
      }
    );
  }
  return id;
}

/**
 * Durably enqueues adopted session chunk keys into `storage_blob_deletions` inside the
 * transaction that marks a session `committed` or `aborted` (`R4-P2-04`).
 * Normal Phase 4 immediate cleanup marks rows `deleted` on success; any failed or crashed
 * chunk delete stays `pending` and is swept by `CasGcWorker`.
 */
export async function enqueueSessionChunksForDeletionInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    chunks: Array<{ chunkKey?: string | null; sha256?: string | null; sizeBytes?: number | null }>;
  },
  boss?: PgBoss
): Promise<string[]> {
  const rows: Array<{
    id: string;
    tenant_id: string;
    store_kind: 'sync';
    sha256: string;
    object_key: string;
    size_bytes: string;
    status: 'pending';
    attempts: number;
    lease_token: null;
    lease_expires_at: null;
    last_error: null;
    deleted_at: null;
  }> = [];
  const queuedKeys: string[] = [];
  let firstId: string | null = null;
  for (const chunk of input.chunks) {
    const objectKey = typeof chunk.chunkKey === 'string' ? chunk.chunkKey.trim() : '';
    const rawSha = typeof chunk.sha256 === 'string' ? chunk.sha256.trim().toLowerCase() : '';
    if (!objectKey || !/^[0-9a-f]{64}$/.test(rawSha)) {
      continue;
    }
    const sizeBytes =
      typeof chunk.sizeBytes === 'number' && Number.isSafeInteger(chunk.sizeBytes) && chunk.sizeBytes >= 0
        ? chunk.sizeBytes
        : 0;
    const id = crypto.randomUUID();
    rows.push({
      id,
      tenant_id: input.tenantId,
      store_kind: 'sync',
      sha256: rawSha,
      object_key: objectKey,
      size_bytes: String(sizeBytes),
      status: 'pending',
      attempts: 0,
      lease_token: null,
      lease_expires_at: null,
      last_error: null,
      deleted_at: null,
    });
    firstId ??= id;
    queuedKeys.push(objectKey);
  }
  // Batch multi-row inserts (500 rows/batch) to avoid per-chunk SQL round-trips
  // under the tenant hierarchy lock (R5-P3-01).
  const BATCH_SIZE = 500;
  for (let i = 0; i < rows.length; i += BATCH_SIZE) {
    await tx
      .insertInto('storage_blob_deletions')
      .values(rows.slice(i, i + BATCH_SIZE))
      .execute();
  }
  if (boss && firstId) {
    // Do NOT swallow enqueue failures inside the transaction (R6-P2-01):
    // roll back the session state change + pending tombstones together if scheduling fails.
    const jobId = await boss.send(
      OLTP_CAS_GC_QUEUE,
      { tenantId: input.tenantId },
      {
        db: kyselyTxAsBossDb(tx),
        startAfter: 60,
        singletonKey: `cas-gc-chunks:${input.tenantId}:${firstId}`,
        retryLimit: 3,
        expireInSeconds: 120,
      }
    );
    if (jobId === null) {
      throw new Error('Failed to schedule durable CAS GC job for session chunks');
    }
  }
  return queuedKeys;
}

/**
 * Atomically releases a pre-write deletion lease when the object is committed into DB.
 * Returns `false` if the lease already expired or was reclaimed by GC (`409` fail-closed).
 */
export async function releasePrewriteBlobDeletionInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    objectKey: string;
    leaseToken: string;
  }
): Promise<boolean> {
  const res = await sql<{ id: string }>`
    DELETE FROM storage_blob_deletions
     WHERE tenant_id = ${input.tenantId}
       AND object_key = ${input.objectKey}
       AND status = 'processing'
       AND lease_token = ${input.leaseToken}
       AND lease_expires_at > GREATEST(now(), clock_timestamp())
    RETURNING id
  `.execute(tx);
  return res.rows.length > 0;
}

/**
 * Verifies whether a pre-written object is definitely uncommitted and safe to delete
 * after an ambiguous COMMIT (e.g. lost COMMIT response).
 *
 * Serializes against the original Phase 3 transaction by locking the pre-write lease row
 * in `storage_blob_deletions` (`FOR UPDATE`) with a bounded `lock_timeout`. Because Phase 3
 * deletes that exact row inside the commit transaction, this lock blocks until Phase 3
 * either COMMITs (row gone -> returns `false`) or ROLLs BACK (row still `processing` with
 * matching `lease_token` and no committed DB reference -> returns `true`).
 */
export async function verifyPrewriteOrphanAfterAmbiguousCommit(
  db: Kysely<OltpDatabase>,
  input: {
    tenantId: string;
    objectKey: string;
    leaseToken: string;
    storeKind: 'sync' | 'note_attachment';
    beforeLock?: (tx: Transaction<OltpDatabase>) => Promise<void>;
  }
): Promise<boolean> {
  try {
    return await withTenantTransaction(db, input.tenantId, async (tx) => {
      await sql`SET LOCAL lock_timeout = '2000ms'`.execute(tx);
      if (input.beforeLock) {
        await input.beforeLock(tx);
      }
      const leaseRow = await tx
        .selectFrom('storage_blob_deletions')
        .select(['id', 'status', 'lease_token'])
        .where('tenant_id', '=', input.tenantId)
        .where('object_key', '=', input.objectKey)
        .forUpdate()
        .executeTakeFirst();
      if (
        !leaseRow ||
        leaseRow.status !== 'processing' ||
        leaseRow.lease_token !== input.leaseToken
      ) {
        return false;
      }
      if (input.storeKind === 'note_attachment') {
        const committed = await tx
          .selectFrom('note_attachments')
          .select('id')
          .where('tenant_id', '=', input.tenantId)
          .where('object_key', '=', input.objectKey)
          .executeTakeFirst();
        return !committed;
      }
      const committed = await tx
        .selectFrom('storage_blobs')
        .select('sha256')
        .where('tenant_id', '=', input.tenantId)
        .where('object_key', '=', input.objectKey)
        .executeTakeFirst();
      return !committed;
    });
  } catch {
    return false;
  }
}

/**
 * Marks a pre-write deletion lease immediately `pending` so `CasGcWorker` can sweep it
 * if best-effort physical deletion outside the transaction fails.
 *
 * If the lease already expired and GC marked the row `deleted` before a stalled `putObject`
 * completed, re-queues that uncommitted row back to `pending` so the resurrected orphan
 * object is reclaimed on the next GC cycle (`P2-03`).
 */
export async function markPrewriteBlobDeletionPendingInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    objectKey: string;
    leaseToken: string;
    storeKind?: 'sync' | 'note_attachment';
  }
): Promise<boolean> {
  // Lock matching row(s) first so a concurrent GC completion UPDATE cannot overwrite
  // a re-queued `pending` tombstone back to `deleted` (`R2-P2-01`).
  const lockedRows = await tx
    .selectFrom('storage_blob_deletions')
    .select(['id', 'status', 'lease_token'])
    .where('tenant_id', '=', input.tenantId)
    .where('object_key', '=', input.objectKey)
    .forUpdate()
    .execute();

  const ownRow = lockedRows.find(
    (r) => r.status === 'processing' && r.lease_token === input.leaseToken
  );
  if (ownRow) {
    await tx
      .updateTable('storage_blob_deletions')
      .set({
        status: 'pending',
        lease_token: null,
        lease_expires_at: null,
      })
      .where('tenant_id', '=', input.tenantId)
      .where('id', '=', ownRow.id)
      .execute();
    return true;
  }

  if (!input.storeKind || lockedRows.length === 0) {
    return false;
  }
  const committed =
    input.storeKind === 'note_attachment'
      ? await tx
          .selectFrom('note_attachments')
          .select('id')
          .where('tenant_id', '=', input.tenantId)
          .where('object_key', '=', input.objectKey)
          .executeTakeFirst()
      : await tx
          .selectFrom('storage_blobs')
          .select('sha256')
          .where('tenant_id', '=', input.tenantId)
          .where('object_key', '=', input.objectKey)
          .executeTakeFirst();
  if (committed) {
    return false;
  }
  const targetRow = lockedRows[0]!;
  const requeued = await tx
    .updateTable('storage_blob_deletions')
    .set({
      status: 'pending',
      attempts: 0,
      lease_token: null,
      lease_expires_at: null,
      deleted_at: null,
      last_error: 'requeued_after_late_put_delete_failure',
    })
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', targetRow.id)
    .executeTakeFirst();
  return (requeued.numUpdatedRows ?? 0n) > 0n;
}

/**
 * Best-effort immediate orphan cleanup executed strictly OUTSIDE DB transactions.
 * Marks the tombstone `deleted` on success, or reverts a `processing` lease to `pending`
 * and nudges `CasGcWorker` so failed deletes are guaranteed to be retried.
 */
export async function cleanupPrewrittenOrphanObject(
  db: Kysely<OltpDatabase>,
  options: {
    tenantId: string;
    storeKind: 'sync' | 'note_attachment';
    objectKey: string;
    leaseToken?: string;
    syncStore?: Pick<SyncObjectStore, 'deleteObject'>;
    noteAttachmentStore?: Pick<NoteAttachmentStore, 'deleteObject'>;
    boss?: PgBoss;
    /**
     * Set when the object-store PUT outcome is unknown (e.g. timeout/network error).
     * Still attempts best-effort immediate deletion, but leaves the lease in `processing`
     * until `lease_expires_at` so a late server-side PUT completion is always re-swept (`R3-P2-01`).
     */
    keepLeasePending?: boolean;
  }
): Promise<boolean> {
  const deleter =
    options.storeKind === 'note_attachment'
      ? options.noteAttachmentStore?.deleteObject?.bind(options.noteAttachmentStore)
      : options.syncStore?.deleteObject?.bind(options.syncStore);

  let deleted = false;
  if (deleter) {
    try {
      await deleter(options.objectKey);
      deleted = true;
    } catch {
      deleted = false;
    }
  }

  if (options.keepLeasePending) {
    if (options.leaseToken) {
      await withTenantTransaction(db, options.tenantId, async (tx) => {
        // Lock matching rows first so a GC claim holding a different lease_token cannot
        // overwrite the recheck lease back to `deleted` after a late PUT completes (`R4-P2-01`).
        const lockedRows = await tx
          .selectFrom('storage_blob_deletions')
          .select(['id'])
          .where('tenant_id', '=', options.tenantId)
          .where('object_key', '=', options.objectKey)
          .forUpdate()
          .execute();
        if (lockedRows.length === 0) {
          return;
        }
        const committed =
          options.storeKind === 'note_attachment'
            ? await tx
                .selectFrom('note_attachments')
                .select('id')
                .where('tenant_id', '=', options.tenantId)
                .where('object_key', '=', options.objectKey)
                .executeTakeFirst()
            : await tx
                .selectFrom('storage_blobs')
                .select('sha256')
                .where('tenant_id', '=', options.tenantId)
                .where('object_key', '=', options.objectKey)
                .executeTakeFirst();
        if (committed) {
          return;
        }
        const recheckLeaseToken = crypto.randomUUID();
        const targetIds = lockedRows.map((r) => r.id);
        await sql`
          UPDATE storage_blob_deletions
             SET status = 'processing',
                 lease_token = ${recheckLeaseToken},
                 lease_expires_at = GREATEST(COALESCE(lease_expires_at, now()), now() + interval '60 seconds'),
                 deleted_at = NULL,
                 last_error = 'put_outcome_unknown_recheck'
           WHERE tenant_id = ${options.tenantId}
             AND id = ANY(${targetIds}::text[])
        `.execute(tx);
      }).catch(() => undefined);
    }
    if (options.boss) {
      await options.boss
        .send(
          OLTP_CAS_GC_QUEUE,
          { tenantId: options.tenantId },
          {
            startAfter: 65,
            singletonKey: `cas-gc-unknown:${options.tenantId}:${crypto.randomUUID()}`,
            retryLimit: 3,
            expireInSeconds: 120,
          }
        )
        .catch(() => undefined);
    }
    return false;
  }

  if (deleted) {
    await withTenantTransaction(db, options.tenantId, async (tx) => {
      let query = tx
        .updateTable('storage_blob_deletions')
        .set({
          status: 'deleted',
          lease_token: null,
          lease_expires_at: null,
          last_error: null,
          deleted_at: new Date(),
        })
        .where('tenant_id', '=', options.tenantId)
        .where('object_key', '=', options.objectKey);
      query = options.leaseToken
        ? query.where((eb) =>
            eb.or([
              eb('status', '=', 'pending'),
              eb.and([
                eb('status', '=', 'processing'),
                eb('lease_token', '=', options.leaseToken!),
              ]),
            ])
          )
        : query.where('status', '=', 'pending');
      await query.execute();
    }).catch(() => undefined);
    return true;
  }

  if (options.leaseToken) {
    await withTenantTransaction(db, options.tenantId, (tx) =>
      markPrewriteBlobDeletionPendingInTx(tx, {
        tenantId: options.tenantId,
        objectKey: options.objectKey,
        leaseToken: options.leaseToken!,
        storeKind: options.storeKind,
      })
    ).catch(() => undefined);
  }
  if (options.boss) {
    await options.boss
      .send(
        OLTP_CAS_GC_QUEUE,
        { tenantId: options.tenantId },
        { singletonKey: `cas-gc:${options.tenantId}`, retryLimit: 3, expireInSeconds: 120 }
      )
      .catch(() => undefined);
  }
  return false;
}

/**
 * Pure-DB registration/reuse of a tenant-scoped CAS blob keyed by `(tenant_id, sha256)`.
 * Cross-tenant deduplication is strictly forbidden (`SEC-01` / PoO side-channel defense).
 * Never performs object-store I/O inside the PostgreSQL transaction (`C-07a` / Issue #44).
 *
 * Does NOT increment `ref_count` directly: the caller's subsequent `INSERT INTO file_objects`
 * (with `blob_sha256 = result.blobSha256`) atomically increments `ref_count` and clears
 * `gc_eligible_at` via the `trg_file_objects_sync_blob_ref_count` trigger.
 */
export async function registerOrReusePrewrittenCasBlobInTx(
  tx: Transaction<OltpDatabase>,
  input: {
    tenantId: string;
    sha256: string;
    sizeBytes: number;
    candidateObjectKey?: string;
    prewriteLeaseToken?: string;
  }
): Promise<RegisterPrewrittenCasBlobResult> {
  const safeSha = normalizeCasSha256(input.sha256);

  // Fast path: lock existing blob row in tenant scope so concurrent GC cannot delete it.
  const existing = await tx
    .selectFrom('storage_blobs')
    .select(['object_key', 'size_bytes'])
    .where('tenant_id', '=', input.tenantId)
    .where('sha256', '=', safeSha)
    .forUpdate()
    .executeTakeFirst();

  if (existing) {
    if (Number(existing.size_bytes) !== input.sizeBytes) {
      throw new OltpDomainError(
        'CAS_INTEGRITY_ERROR',
        500,
        'Existing CAS blob size mismatch for matching SHA-256'
      );
    }
    await tx
      .updateTable('storage_blobs')
      .set({
        gc_eligible_at: null,
        updated_at: new Date(),
      })
      .where('tenant_id', '=', input.tenantId)
      .where('sha256', '=', safeSha)
      .execute();

    if (input.candidateObjectKey && input.prewriteLeaseToken) {
      await markPrewriteBlobDeletionPendingInTx(tx, {
        tenantId: input.tenantId,
        objectKey: input.candidateObjectKey,
        leaseToken: input.prewriteLeaseToken,
        storeKind: 'sync',
      });
    }

    return {
      status: 'ok',
      objectKey: existing.object_key,
      blobSha256: safeSha,
      deduplicated: true,
      ...(input.candidateObjectKey ? { orphanObjectKey: input.candidateObjectKey } : {}),
    };
  }

  if (!input.candidateObjectKey || !input.prewriteLeaseToken) {
    return { status: 'needs_prewrite' };
  }

  const candidateObjectKey = input.candidateObjectKey;
  const leaseReleased = await releasePrewriteBlobDeletionInTx(tx, {
    tenantId: input.tenantId,
    objectKey: candidateObjectKey,
    leaseToken: input.prewriteLeaseToken,
  });
  if (!leaseReleased) {
    throw new OltpDomainError(
      'UPLOAD_PREWRITE_EXPIRED',
      409,
      'Pre-written upload object lease expired; retry commit'
    );
  }

  const upserted = await sql<{ object_key: string; size_bytes: string }>`
    INSERT INTO storage_blobs (tenant_id, sha256, size_bytes, object_key, ref_count, gc_eligible_at)
    VALUES (${input.tenantId}, ${safeSha}, ${String(input.sizeBytes)}, ${candidateObjectKey}, 0, NULL)
    ON CONFLICT (tenant_id, sha256)
    DO UPDATE SET
      gc_eligible_at = NULL,
      updated_at = now()
    RETURNING object_key, size_bytes::text AS size_bytes
  `.execute(tx);
  const row = upserted.rows[0]!;

  if (row.object_key === candidateObjectKey) {
    return {
      status: 'ok',
      objectKey: candidateObjectKey,
      blobSha256: safeSha,
      deduplicated: false,
      newlyWrittenObjectKey: candidateObjectKey,
    };
  }

  // Concurrent upload won the INSERT race; record our losing candidate for GC and return it for immediate cleanup.
  if (Number(row.size_bytes) !== input.sizeBytes) {
    await tx
      .insertInto('storage_blob_deletions')
      .values({
        id: crypto.randomUUID(),
        tenant_id: input.tenantId,
        store_kind: 'sync',
        sha256: safeSha,
        object_key: candidateObjectKey,
        size_bytes: String(input.sizeBytes),
        status: 'pending',
        attempts: 0,
        lease_token: null,
        lease_expires_at: null,
        last_error: null,
        deleted_at: null,
      })
      .onConflict((oc) => oc.column('object_key').doNothing())
      .execute();
    throw new OltpDomainError(
      'CAS_INTEGRITY_ERROR',
      500,
      'Existing CAS blob size mismatch for matching SHA-256'
    );
  }

  await tx
    .insertInto('storage_blob_deletions')
    .values({
      id: crypto.randomUUID(),
      tenant_id: input.tenantId,
      store_kind: 'sync',
      sha256: safeSha,
      object_key: candidateObjectKey,
      size_bytes: String(input.sizeBytes),
      status: 'pending',
      attempts: 0,
      lease_token: null,
      lease_expires_at: null,
      last_error: null,
      deleted_at: null,
    })
    .onConflict((oc) => oc.column('object_key').doNothing())
    .execute();

  return {
    status: 'ok',
    objectKey: row.object_key,
    blobSha256: safeSha,
    deduplicated: true,
    orphanObjectKey: candidateObjectKey,
  };
}

/**
 * Three-phase outside-transaction helper for staging and registering a tenant-scoped CAS blob.
 * Used by standalone callers/tests (`tenant-cas.pg.test.ts`).
 */
export async function stageAndRegisterCasBlobWithStore(
  db: Kysely<OltpDatabase>,
  store: SyncObjectStore,
  input: {
    tenantId: string;
    sha256: string;
    bytes: Uint8Array;
  },
  boss?: PgBoss
): Promise<RegisterCasBlobResult> {
  const safeSha = normalizeCasSha256(input.sha256);
  const actualSha = crypto.createHash('sha256').update(input.bytes).digest('hex');
  if (!sha256EqualsConstantTime(actualSha, safeSha)) {
    throw new OltpDomainError(
      'SHA256_MISMATCH',
      422,
      'CAS blob payload SHA-256 did not match expected digest'
    );
  }

  const fastHit = await withTenantTransaction(db, input.tenantId, (tx) =>
    registerOrReusePrewrittenCasBlobInTx(tx, {
      tenantId: input.tenantId,
      sha256: safeSha,
      sizeBytes: input.bytes.byteLength,
    })
  );
  if (fastHit.status === 'ok') {
    return fastHit;
  }

  const candidateObjectKey = buildCasBlobObjectKey(input.tenantId, safeSha, crypto.randomUUID());
  const leaseToken = crypto.randomUUID();
  await withTenantTransaction(db, input.tenantId, (tx) =>
    reservePrewriteBlobDeletionInTx(
      tx,
      {
        tenantId: input.tenantId,
        storeKind: 'sync',
        sha256: safeSha,
        objectKey: candidateObjectKey,
        sizeBytes: input.bytes.byteLength,
        leaseToken,
      },
      boss
    )
  );

  let putSucceeded = false;
  try {
    await store.putObject(candidateObjectKey, input.bytes);
    putSucceeded = true;
  } catch (err) {
    await cleanupPrewrittenOrphanObject(db, {
      tenantId: input.tenantId,
      storeKind: 'sync',
      objectKey: candidateObjectKey,
      leaseToken,
      syncStore: store,
      boss,
      keepLeasePending: true,
    });
    throw err;
  }

  let txCallbackCompleted = false;
  try {
    const res = await withTenantTransaction(db, input.tenantId, async (tx) => {
      const out = await registerOrReusePrewrittenCasBlobInTx(tx, {
        tenantId: input.tenantId,
        sha256: safeSha,
        sizeBytes: input.bytes.byteLength,
        candidateObjectKey,
        prewriteLeaseToken: leaseToken,
      });
      txCallbackCompleted = true;
      return out;
    });
    if (res.status !== 'ok') {
      throw new OltpDomainError(
        'UPLOAD_PREWRITE_EXPIRED',
        409,
        'Pre-written upload object lease expired; retry commit'
      );
    }
    if (res.orphanObjectKey) {
      await cleanupPrewrittenOrphanObject(db, {
        tenantId: input.tenantId,
        storeKind: 'sync',
        objectKey: res.orphanObjectKey,
        leaseToken: res.orphanObjectKey === candidateObjectKey ? leaseToken : undefined,
        syncStore: store,
        boss,
      });
    }
    return res;
  } catch (err) {
    if (putSucceeded) {
      const safeToDelete = txCallbackCompleted
        ? await verifyPrewriteOrphanAfterAmbiguousCommit(db, {
            tenantId: input.tenantId,
            storeKind: 'sync',
            objectKey: candidateObjectKey,
            leaseToken,
          })
        : true;
      if (safeToDelete) {
        await cleanupPrewrittenOrphanObject(db, {
          tenantId: input.tenantId,
          storeKind: 'sync',
          objectKey: candidateObjectKey,
          leaseToken,
          syncStore: store,
          boss,
        });
      }
    }
    throw err;
  }
}

/**
 * Evaluates whether `userId` holds an `owner` grant (which carries `trash.purge`)
 * directly on `folderId` or any ancestor folder in `folder_closures`, INCLUDING
 * soft-deleted folders so non-admin folder owners can purge trashed folder contents.
 */
async function hasTrashedFolderPurgeGrantInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  userId: string,
  folderId: string,
  asOf?: Date
): Promise<boolean> {
  const res = await sql<{ allowed: boolean }>`
    SELECT EXISTS (
      SELECT 1
        FROM folder_closures fc
        JOIN permissions p
          ON p.tenant_id = fc.tenant_id
         AND p.target_type = 'folder'
         AND p.target_id = fc.ancestor_id
       WHERE fc.tenant_id = ${tenantId}
         AND fc.descendant_id = ${folderId}
         AND p.role IN ('owner', 'co_owner')
         AND ${permissionNotExpiredSql('p', asOf)}
         AND (
           (p.grantee_type = 'user' AND p.grantee_id = ${userId})
           OR (
             p.grantee_type = 'group'
             AND EXISTS (
               SELECT 1
                 FROM group_members gm
                WHERE gm.tenant_id = fc.tenant_id
                  AND gm.group_id = p.grantee_id
                  AND gm.user_id = ${userId}
             )
           )
         )
    ) AS allowed
  `.execute(tx);
  return Boolean(res.rows[0]?.allowed);
}

export type PurgeTrashedFileResult =
  | {
      purged: true;
      fileId: string;
      dereferencedBlobCount: number;
      dereferencedBlobSha256s: string[];
      legacyObjectKeysToDelete: string[];
      noteAttachmentKeysToDelete: string[];
      gcScheduledCount: number;
    }
  | {
      purged: false;
      blocked: true;
      status: 423;
      code: 'LEGAL_HOLD_ACTIVE' | 'RETENTION_POLICY_ACTIVE';
      message: string;
      protection: PurgeProtectionResult;
    };

/**
 * Permanently purges a trashed file after enforcing active-user, visibility/authz BEFORE
 * trash state (no existence/trash-state oracle), `trash.purge` (including trashed-ancestor
 * folder `owner`/`co_owner`), quarantine, Legal Hold, and Retention Policy checks.
 */
export async function purgeTrashedFileInTx(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  input: {
    fileId: string;
    actorIp?: string;
    correlationId?: string;
    now?: Date;
    retentionNow?: Date;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<PurgeTrashedFileResult> {
  await lockTenantFolderHierarchy(tx, caller.tenantId);

  const userRow = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', caller.tenantId)
    .where('id', '=', caller.id)
    .forShare()
    .executeTakeFirst();
  if (!userRow || userRow.status !== 'active') {
    throw new OltpDomainError('USER_INACTIVE', 403, 'User is inactive or does not exist');
  }
  const user: OltpAuthUser = {
    id: userRow.id,
    tenantId: userRow.tenant_id,
    email: userRow.email,
    role: userRow.role,
    userType: userRow.user_type,
    status: userRow.status,
    ...(caller.apiToken ? { apiToken: caller.apiToken } : {}),
  };

  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'name', 'classification', 'size_bytes', 'deleted_at'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .forUpdate()
    .executeTakeFirst();
  if (!fileRow) {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }

  const now = input.now ?? (await readDbClockTimestampInTx(tx));
  const retentionNow = input.retentionNow ?? now;

  const access = await resolveTargetAccess(tx, user, 'file', fileRow.id, { asOf: now });
  const isTrashed = fileRow.deleted_at !== null || (access?.deletedAt ?? null) !== null;
  const isAdmin = isTenantAdmin(user);
  const hasFolderTrashPurge =
    isTrashed && !isAdmin && fileRow.folder_id !== null
      ? await hasTrashedFolderPurgeGrantInTx(tx, user.tenantId, user.id, fileRow.folder_id, now)
      : false;

  const hasVisibility = isAdmin || access?.accessMode === 'full' || hasFolderTrashPurge;
  if (!hasVisibility) {
    // Return 404 before checking trash state or purge capability to prevent existence oracles (`SEC-01`).
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }

  const canPurge =
    isAdmin ||
    (access?.accessMode === 'full' && can(access.capabilities, 'trash.purge')) ||
    hasFolderTrashPurge;
  if (!canPurge) {
    throw new OltpDomainError('FORBIDDEN', 403, 'Forbidden: trash.purge capability required');
  }

  if (!isTrashed) {
    throw new OltpDomainError(
      'FILE_NOT_IN_TRASH',
      409,
      'File must be moved to trash before permanent purge'
    );
  }

  const quarantined = await tx
    .selectFrom('file_tags')
    .select('tag')
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileRow.id)
    .where('tag', '=', 'quarantined')
    .executeTakeFirst();
  if (quarantined && !isAdmin) {
    throw new OltpDomainError(
      'FILE_QUARANTINED',
      403,
      'Quarantined files can only be purged by a tenant administrator'
    );
  }

  const protection = await checkPurgeProtectionInTx(tx, user.tenantId, 'file', fileRow.id, {
    now: retentionNow,
  });
  if (protection.blocked) {
    const code =
      protection.reason === 'retention_policy'
        ? 'RETENTION_POLICY_ACTIVE'
        : 'LEGAL_HOLD_ACTIVE';
    const message = formatPurgeProtectionMessage(protection);
    const operationId = crypto.randomUUID();
    const scopeSnapshot = {
      tenantId: user.tenantId,
      targetType: 'file',
      targetId: fileRow.id,
      actorId: user.id,
      classification: fileRow.classification,
      capturedAt: now.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId: user.tenantId,
      operationId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: input.actorIp,
      action: 'trash.purge_blocked',
      targetType: 'file',
      targetId: fileRow.id,
      status: 'blocked',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        reason: protection.reason,
        holdId: protection.holdId ?? null,
        holdName: protection.holdName ?? null,
        policyId: protection.policyId ?? null,
        policyName: protection.policyName ?? null,
        retainUntil: protection.retainUntil ?? null,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId: user.tenantId,
        operationId,
        eventType: 'trash.purge_blocked',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          actorId: user.id,
          fileId: fileRow.id,
          reason: protection.reason,
          status: 'blocked',
        },
      },
      boss,
      { capacityPolicy: input.auditCapacityPolicy }
    );
    return {
      purged: false,
      blocked: true,
      status: 423,
      code,
      message,
      protection,
    };
  }

  await assertAuditCapacityAvailable(tx, user.tenantId, input.auditCapacityPolicy);

  const objectRows = await tx
    .selectFrom('file_objects')
    .select(['object_key', 'blob_sha256', 'content_sha256', 'size_bytes'])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileRow.id)
    .execute();

  // Capture Nobita native note attachment keys BEFORE `DELETE FROM files` cascades `note_attachments`.
  const noteAttachmentRows = await tx
    .selectFrom('note_attachments')
    .select(['object_key', 'content_sha256', 'size_bytes'])
    .where('tenant_id', '=', user.tenantId)
    .where('file_id', '=', fileRow.id)
    .execute();
  const noteAttachmentByKey = new Map<string, { sha256: string; sizeBytes: string }>();
  for (const r of noteAttachmentRows) {
    if (!noteAttachmentByKey.has(r.object_key)) {
      noteAttachmentByKey.set(r.object_key, {
        sha256: r.content_sha256.toLowerCase(),
        sizeBytes: String(r.size_bytes),
      });
    }
  }
  const noteAttachmentKeysToDelete = [...noteAttachmentByKey.keys()];

  const dereferencedBlobSha256s = [
    ...new Set(
      objectRows
        .map((r) => r.blob_sha256)
        .filter((s): s is string => typeof s === 'string' && s.length === 64)
    ),
  ];
  const legacyByKey = new Map<string, { sha256: string; sizeBytes: string }>();
  for (const r of objectRows) {
    if (r.blob_sha256 === null && !legacyByKey.has(r.object_key)) {
      legacyByKey.set(r.object_key, {
        sha256: r.content_sha256.toLowerCase(),
        sizeBytes: String(r.size_bytes),
      });
    }
  }
  const candidateLegacyKeys = [...legacyByKey.keys()];

  // Remove direct file-level permissions (no FK from `permissions` to `files`) and
  // advance tenant `authz_epoch` so clients holding stale direct-grant caches reset cleanly.
  const deletedDirectPerms = await tx
    .deleteFrom('permissions')
    .where('tenant_id', '=', user.tenantId)
    .where('target_type', '=', 'file')
    .where('target_id', '=', fileRow.id)
    .returning('id')
    .execute();
  if (deletedDirectPerms.length > 0) {
    await tx
      .updateTable('tenants')
      .set({ authz_epoch: sql<string>`authz_epoch + 1`, updated_at: new Date() })
      .where('id', '=', user.tenantId)
      .execute();
  }

  // Deleting `files` cascades to `file_objects`, triggering `sync_storage_blob_ref_count()`.
  await tx
    .deleteFrom('files')
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', fileRow.id)
    .execute();

  // Durably record tombstones for unreferenced legacy (non-CAS) object keys AND Nobita
  // note attachment keys so Phase 2 GC guarantees deletion even across crashes or unconfigured stores.
  const legacyObjectKeysToDelete: string[] = [];
  if (candidateLegacyKeys.length > 0) {
    const stillReferenced = await tx
      .selectFrom('file_objects')
      .select('object_key')
      .where('tenant_id', '=', user.tenantId)
      .where('blob_sha256', 'is', null)
      .where('object_key', 'in', candidateLegacyKeys)
      .execute();
    const stillReferencedSet = new Set(stillReferenced.map((r) => r.object_key));
    for (const key of candidateLegacyKeys) {
      if (!stillReferencedSet.has(key)) {
        legacyObjectKeysToDelete.push(key);
        const meta = legacyByKey.get(key)!;
        const safeSha = /^[0-9a-f]{64}$/.test(meta.sha256) ? meta.sha256 : '0'.repeat(64);
        await tx
          .insertInto('storage_blob_deletions')
          .values({
            id: crypto.randomUUID(),
            tenant_id: user.tenantId,
            store_kind: 'sync',
            sha256: safeSha,
            object_key: key,
            size_bytes: meta.sizeBytes,
            status: 'pending',
            attempts: 0,
            lease_token: null,
            lease_expires_at: null,
            last_error: null,
            deleted_at: null,
          })
          .onConflict((oc) => oc.column('object_key').doNothing())
          .execute();
      }
    }
  }

  for (const attKey of noteAttachmentKeysToDelete) {
    const meta = noteAttachmentByKey.get(attKey)!;
    const safeSha = /^[0-9a-f]{64}$/.test(meta.sha256) ? meta.sha256 : '0'.repeat(64);
    await tx
      .insertInto('storage_blob_deletions')
      .values({
        id: crypto.randomUUID(),
        tenant_id: user.tenantId,
        store_kind: 'note_attachment',
        sha256: safeSha,
        object_key: attKey,
        size_bytes: meta.sizeBytes,
        status: 'pending',
        attempts: 0,
        lease_token: null,
        lease_expires_at: null,
        last_error: null,
        deleted_at: null,
      })
      .onConflict((oc) => oc.column('object_key').doNothing())
      .execute();
  }

  let gcScheduledCount = 0;
  if (dereferencedBlobSha256s.length > 0) {
    const eligibleNow = await tx
      .selectFrom('storage_blobs')
      .select(['sha256', 'gc_eligible_at'])
      .where('tenant_id', '=', user.tenantId)
      .where('sha256', 'in', dereferencedBlobSha256s)
      .where('ref_count', '=', '0')
      .execute();
    gcScheduledCount = eligibleNow.length;
  }

  if (
    boss &&
    (gcScheduledCount > 0 ||
      legacyObjectKeysToDelete.length > 0 ||
      noteAttachmentKeysToDelete.length > 0)
  ) {
    let startAfter = 0;
    if (legacyObjectKeysToDelete.length === 0 && noteAttachmentKeysToDelete.length === 0) {
      const policy = await tx
        .selectFrom('tenant_policies')
        .select('cas_gc_grace_seconds')
        .where('tenant_id', '=', user.tenantId)
        .executeTakeFirst();
      startAfter = Math.max(0, policy?.cas_gc_grace_seconds ?? DEFAULT_CAS_GC_GRACE_SECONDS);
    }
    await boss.send(
      OLTP_CAS_GC_QUEUE,
      { tenantId: user.tenantId },
      {
        db: kyselyTxAsBossDb(tx),
        startAfter,
        singletonKey: `cas-gc:${user.tenantId}`,
        retryLimit: 3,
        expireInSeconds: 120,
      }
    );
  }

  await lockTenantSyncFeed(tx, user.tenantId);
  await tx
    .insertInto('sync_changes')
    .values({
      tenant_id: user.tenantId,
      entity_type: 'file',
      entity_id: fileRow.id,
      folder_id: fileRow.folder_id,
      action: 'file.purged',
      payload_json: {},
    })
    .execute();

  const operationId = crypto.randomUUID();
  const scopeSnapshot = {
    tenantId: user.tenantId,
    targetType: 'file',
    targetId: fileRow.id,
    actorId: user.id,
    classification: fileRow.classification,
    capturedAt: now.toISOString(),
  };
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'file.purged',
    targetType: 'file',
    targetId: fileRow.id,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      dereferencedBlobCount: dereferencedBlobSha256s.length,
      gcScheduledCount,
      legacyObjectKeyCount: legacyObjectKeysToDelete.length,
      noteAttachmentCount: noteAttachmentKeysToDelete.length,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'file.purged',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        fileId: fileRow.id,
        gcScheduledCount,
        status: 'purged',
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    purged: true,
    fileId: fileRow.id,
    dereferencedBlobCount: dereferencedBlobSha256s.length,
    dereferencedBlobSha256s,
    legacyObjectKeysToDelete,
    noteAttachmentKeysToDelete,
    gcScheduledCount,
  };
}

export interface ReclaimCasBlobsResult {
  reclaimedCount: number;
  reclaimedBytes: number;
  healedCount: number;
  skippedLegacyRefCount: number;
  tombstoneIds: string[];
}

/**
 * Phase 1 of two-phase race-free CAS GC: locks eligible `storage_blobs` (`ref_count = 0`),
 * checks audit capacity before deleting, verifies zero references exist in `file_objects`,
 * deletes the `storage_blobs` rows, and persists tombstones in `storage_blob_deletions`.
 */
export async function reclaimEligibleCasBlobsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  options?: {
    limit?: number;
    now?: Date;
    ignoreGracePeriod?: boolean;
    actorId?: string | null;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
  },
  boss?: PgBoss
): Promise<ReclaimCasBlobsResult> {
  const limit = Math.min(Math.max(Math.floor(options?.limit ?? 100), 1), 500);
  const nowParam = options?.now ?? null;
  const ignoreGrace = Boolean(options?.ignoreGracePeriod);

  // Use PostgreSQL `now()` when `options.now` is omitted to avoid app-vs-DB clock skew (`H-5`).
  const candidates = await sql<{
    sha256: string;
    object_key: string;
    size_bytes: string;
  }>`
    SELECT sha256, object_key, size_bytes::text AS size_bytes
      FROM storage_blobs
     WHERE tenant_id = ${tenantId}
       AND ref_count = 0
       AND (
         ${ignoreGrace}::boolean = true
         OR (
           gc_eligible_at IS NOT NULL
           AND gc_eligible_at <= COALESCE(${nowParam}::timestamptz, now())
         )
       )
     ORDER BY gc_eligible_at ASC NULLS FIRST, sha256 ASC
     LIMIT ${limit}
     FOR UPDATE SKIP LOCKED
  `.execute(tx);

  if (candidates.rows.length === 0) {
    return {
      reclaimedCount: 0,
      reclaimedBytes: 0,
      healedCount: 0,
      skippedLegacyRefCount: 0,
      tombstoneIds: [],
    };
  }

  // Fail closed on audit capacity BEFORE scanning/deleting up to `limit` blobs (`M-5`).
  await assertAuditCapacityAvailable(tx, tenantId, options?.auditCapacityPolicy);

  const effectiveNow = options?.now ?? new Date();
  let reclaimedCount = 0;
  let reclaimedBytes = 0;
  let healedCount = 0;
  let skippedLegacyRefCount = 0;
  const tombstoneIds: string[] = [];

  for (const candidate of candidates.rows) {
    // Defense-in-depth: confirm no `file_objects` row still references this blob via FK column.
    const refCountRes = await sql<{ cnt: string }>`
      SELECT COUNT(*)::text AS cnt
        FROM file_objects
       WHERE tenant_id = ${tenantId}
         AND blob_sha256 = ${candidate.sha256}
    `.execute(tx);
    const actualRefs = Number(refCountRes.rows[0]?.cnt ?? 0);
    if (actualRefs > 0) {
      await tx
        .updateTable('storage_blobs')
        .set({
          ref_count: String(actualRefs),
          gc_eligible_at: null,
          updated_at: effectiveNow,
        })
        .where('tenant_id', '=', tenantId)
        .where('sha256', '=', candidate.sha256)
        .execute();
      healedCount += 1;
      continue;
    }

    // Defense-in-depth: confirm no legacy (non-CAS) row references the same `object_key`
    // (backed by partial index `idx_file_objects_tenant_legacy_object_key`).
    const legacyRef = await tx
      .selectFrom('file_objects')
      .select('file_id')
      .where('tenant_id', '=', tenantId)
      .where('blob_sha256', 'is', null)
      .where('object_key', '=', candidate.object_key)
      .executeTakeFirst();
    if (legacyRef) {
      skippedLegacyRefCount += 1;
      continue;
    }

    const deletedRow = await tx
      .deleteFrom('storage_blobs')
      .where('tenant_id', '=', tenantId)
      .where('sha256', '=', candidate.sha256)
      .where('ref_count', '=', '0')
      .returning(['sha256', 'object_key', 'size_bytes'])
      .executeTakeFirst();
    if (!deletedRow) {
      continue;
    }

    const tombstoneId = crypto.randomUUID();
    const inserted = await tx
      .insertInto('storage_blob_deletions')
      .values({
        id: tombstoneId,
        tenant_id: tenantId,
        store_kind: 'sync',
        sha256: deletedRow.sha256,
        object_key: deletedRow.object_key,
        size_bytes: String(deletedRow.size_bytes),
        status: 'pending',
        attempts: 0,
        lease_token: null,
        lease_expires_at: null,
        last_error: null,
        deleted_at: null,
      })
      .onConflict((oc) => oc.column('object_key').doNothing())
      .returning('id')
      .executeTakeFirst();

    if (inserted) {
      tombstoneIds.push(inserted.id);
    }
    reclaimedCount += 1;
    reclaimedBytes += Number(deletedRow.size_bytes);
  }

  if (reclaimedCount > 0) {
    const operationId = crypto.randomUUID();
    const scopeSnapshot = {
      tenantId,
      targetType: 'storage_gc',
      targetId: tenantId,
      ...(options?.actorId ? { actorId: options.actorId } : {}),
      capturedAt: effectiveNow.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId,
      operationId,
      actorId: options?.actorId ?? null,
      action: 'storage.blob.gc_scheduled',
      targetType: 'storage_gc',
      targetId: tenantId,
      status: 'allowed',
      scopeSnapshot,
      correlationId: options?.correlationId ?? null,
      metadata: {
        reclaimedCount,
        reclaimedBytes,
        healedCount,
        skippedLegacyRefCount,
      },
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId,
        operationId,
        eventType: 'storage.blob.gc_scheduled',
        sink: 'retraced',
        scopeSnapshot,
        payload: {
          reclaimedCount,
          reclaimedBytes,
        },
      },
      boss,
      { capacityPolicy: options?.auditCapacityPolicy }
    );
  }

  return {
    reclaimedCount,
    reclaimedBytes,
    healedCount,
    skippedLegacyRefCount,
    tombstoneIds,
  };
}

export interface DrainDeletionsResult {
  deletedCount: number;
  failedCount: number;
  deadLetteredCount: number;
  deletedBytes: number;
}

/**
 * Phase 2 of two-phase race-free CAS GC: atomically claims tombstones via
 * `FOR UPDATE SKIP LOCKED` with a fencing `lease_token`, deletes physical objects
 * OUTSIDE DB transactions, and commits fenced status updates (`deleted` / `failed` / `dead_letter`).
 * Prevents status regression (`deleted` -> `failed`) and double-counting under concurrency (`C-2`).
 */
export async function drainStorageBlobDeletions(
  db: Kysely<OltpDatabase>,
  store: SyncObjectStore | undefined,
  tenantId: string,
  options?: {
    limit?: number;
    leaseMs?: number;
    signal?: AbortSignal;
    noteAttachmentStore?: Pick<NoteAttachmentStore, 'deleteObject'>;
  }
): Promise<DrainDeletionsResult> {
  const limit = Math.min(Math.max(Math.floor(options?.limit ?? 100), 1), 500);
  const leaseMs = Math.max(100, Math.floor(options?.leaseMs ?? DEFAULT_TOMBSTONE_LEASE_MS));
  const leaseToken = crypto.randomUUID();
  const canDeleteSync = Boolean(store);
  const canDeleteNoteAtt = Boolean(options?.noteAttachmentStore?.deleteObject);

  if (!canDeleteSync && !canDeleteNoteAtt) {
    return { deletedCount: 0, failedCount: 0, deadLetteredCount: 0, deletedBytes: 0 };
  }

  const claimed = await withTenantTransaction(db, tenantId, async (tx) => {
    const res = await sql<{
      id: string;
      store_kind: 'sync' | 'note_attachment';
      object_key: string;
      size_bytes: string;
      attempts: number;
    }>`
      WITH to_claim AS (
        SELECT id
          FROM storage_blob_deletions
         WHERE tenant_id = ${tenantId}
           AND (
             (store_kind = 'sync' AND ${canDeleteSync}::boolean = true)
             OR (store_kind = 'note_attachment' AND ${canDeleteNoteAtt}::boolean = true)
           )
           AND (
             (status IN ('pending', 'failed') AND attempts < ${MAX_TOMBSTONE_DELETE_ATTEMPTS})
             OR (status = 'processing' AND lease_expires_at IS NOT NULL AND lease_expires_at < now())
           )
         ORDER BY created_at ASC, id ASC
         LIMIT ${limit}
         FOR UPDATE SKIP LOCKED
      )
      UPDATE storage_blob_deletions d
         SET status = 'processing',
             lease_token = ${leaseToken},
             lease_expires_at = now() + (${leaseMs}::text || ' milliseconds')::interval
        FROM to_claim tc
       WHERE d.tenant_id = ${tenantId}
         AND d.id = tc.id
      RETURNING d.id, d.store_kind, d.object_key, d.size_bytes::text AS size_bytes, d.attempts
    `.execute(tx);
    return res.rows;
  });

  let deletedCount = 0;
  let failedCount = 0;
  let deadLetteredCount = 0;
  let deletedBytes = 0;

  for (let i = 0; i < claimed.length; i += 1) {
    if (options?.signal?.aborted) {
      const remainingIds = claimed.slice(i).map((r) => r.id);
      if (remainingIds.length > 0) {
        await withTenantTransaction(db, tenantId, (tx) =>
          tx
            .updateTable('storage_blob_deletions')
            .set({
              status: 'pending',
              lease_token: null,
              lease_expires_at: null,
            })
            .where('tenant_id', '=', tenantId)
            .where('id', 'in', remainingIds)
            .where('status', '=', 'processing')
            .where('lease_token', '=', leaseToken)
            .execute()
        ).catch(() => undefined);
      }
      break;
    }

    const row = claimed[i]!;
    try {
      if (row.store_kind === 'note_attachment') {
        if (!options?.noteAttachmentStore?.deleteObject) {
          await withTenantTransaction(db, tenantId, (tx) =>
            tx
              .updateTable('storage_blob_deletions')
              .set({
                status: 'pending',
                lease_token: null,
                lease_expires_at: null,
              })
              .where('tenant_id', '=', tenantId)
              .where('id', '=', row.id)
              .where('status', '=', 'processing')
              .where('lease_token', '=', leaseToken)
              .execute()
          ).catch(() => undefined);
          continue;
        }
        await options.noteAttachmentStore.deleteObject(row.object_key);
      } else {
        if (!store) {
          await withTenantTransaction(db, tenantId, (tx) =>
            tx
              .updateTable('storage_blob_deletions')
              .set({
                status: 'pending',
                lease_token: null,
                lease_expires_at: null,
              })
              .where('tenant_id', '=', tenantId)
              .where('id', '=', row.id)
              .where('status', '=', 'processing')
              .where('lease_token', '=', leaseToken)
              .execute()
          ).catch(() => undefined);
          continue;
        }
        await store.deleteObject(row.object_key);
      }
      const updated = await withTenantTransaction(db, tenantId, (tx) =>
        tx
          .updateTable('storage_blob_deletions')
          .set({
            status: 'deleted',
            attempts: sql<number>`attempts + 1`,
            lease_token: null,
            lease_expires_at: null,
            last_error: null,
            deleted_at: new Date(),
          })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', row.id)
          .where('status', '=', 'processing')
          .where('lease_token', '=', leaseToken)
          .returning('id')
          .executeTakeFirst()
      );
      if (updated) {
        deletedCount += 1;
        deletedBytes += Number(row.size_bytes);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const nextAttempts = row.attempts + 1;
      const exhausted = nextAttempts >= MAX_TOMBSTONE_DELETE_ATTEMPTS;
      const updated = await withTenantTransaction(db, tenantId, (tx) =>
        tx
          .updateTable('storage_blob_deletions')
          .set({
            status: exhausted ? 'dead_letter' : 'failed',
            attempts: sql<number>`attempts + 1`,
            lease_token: null,
            lease_expires_at: null,
            last_error: msg.slice(0, 500),
          })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', row.id)
          .where('status', '=', 'processing')
          .where('lease_token', '=', leaseToken)
          .returning('id')
          .executeTakeFirst()
      ).catch(() => undefined);
      if (updated) {
        failedCount += 1;
        if (exhausted) {
          deadLetteredCount += 1;
        }
      }
    }
  }

  return { deletedCount, failedCount, deadLetteredCount, deletedBytes };
}

export interface CasGcCycleResult {
  phase1: ReclaimCasBlobsResult;
  phase2: DrainDeletionsResult;
}

/**
 * Runs Phase 2 first (so already-committed tombstones drain independently of any outbox
 * capacity halt), then Phase 1, then drains any newly created tombstones immediately.
 */
export async function runTenantCasGcCycle(
  db: Kysely<OltpDatabase>,
  store: SyncObjectStore,
  tenantId: string,
  options?: {
    limit?: number;
    now?: Date;
    ignoreGracePeriod?: boolean;
    actorId?: string | null;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    signal?: AbortSignal;
    noteAttachmentStore?: Pick<NoteAttachmentStore, 'deleteObject'>;
  },
  boss?: PgBoss
): Promise<CasGcCycleResult> {
  const preDrain = await drainStorageBlobDeletions(db, store, tenantId, {
    limit: options?.limit,
    signal: options?.signal,
    noteAttachmentStore: options?.noteAttachmentStore,
  });

  if (options?.signal?.aborted) {
    return {
      phase1: {
        reclaimedCount: 0,
        reclaimedBytes: 0,
        healedCount: 0,
        skippedLegacyRefCount: 0,
        tombstoneIds: [],
      },
      phase2: preDrain,
    };
  }

  const phase1 = await withTenantTransaction(db, tenantId, (tx) =>
    reclaimEligibleCasBlobsInTx(tx, tenantId, options, boss)
  );

  let phase2 = preDrain;
  if (phase1.tombstoneIds.length > 0 && !options?.signal?.aborted) {
    const postDrain = await drainStorageBlobDeletions(db, store, tenantId, {
      limit: options?.limit,
      signal: options?.signal,
      noteAttachmentStore: options?.noteAttachmentStore,
    });
    phase2 = {
      deletedCount: preDrain.deletedCount + postDrain.deletedCount,
      failedCount: preDrain.failedCount + postDrain.failedCount,
      deadLetteredCount: preDrain.deadLetteredCount + postDrain.deadLetteredCount,
      deletedBytes: preDrain.deletedBytes + postDrain.deletedBytes,
    };
  }

  return { phase1, phase2 };
}

const CANONICAL_CLASSIFICATIONS: readonly ClassificationLabel[] = [
  'unset',
  'public',
  'internal',
  'confidential',
];

export interface ClassificationStorageBucketDto {
  classification: ClassificationLabel;
  activeFileCount: number;
  activeBytes: number;
  trashedFileCount: number;
  trashedBytes: number;
}

export interface TenantStorageStatsDto {
  quotaBytes: number;
  logicalBytes: number;
  trashedLogicalBytes: number;
  casLogicalBytes: number;
  physicalBlobBytes: number;
  gcPendingBytes: number;
  tombstonePendingBytes: number;
  activeFileCount: number;
  trashedFileCount: number;
  activeBlobCount: number;
  gcPendingBlobCount: number;
  savedBytes: number;
  dedupRatio: number;
  byClassification: ClassificationStorageBucketDto[];
}

export interface ReconcileTenantStorageStatsResult {
  reconciled: boolean;
  driftedClassifications: ClassificationLabel[];
  before: ClassificationStorageBucketDto[];
  after: ClassificationStorageBucketDto[];
}

/**
 * O(1) lookup of per-classification file/byte counters from `tenant_storage_stats`
 * (at most 4 rows per tenant under `FORCE RLS`).
 */
export async function listTenantClassificationStorageStatsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<ClassificationStorageBucketDto[]> {
  const rows = await tx
    .selectFrom('tenant_storage_stats')
    .select([
      'classification',
      'active_file_count',
      'active_bytes',
      'trashed_file_count',
      'trashed_bytes',
    ])
    .where('tenant_id', '=', tenantId)
    .orderBy('classification', 'asc')
    .execute();

  const byLabel = new Map<ClassificationLabel, ClassificationStorageBucketDto>();
  for (const row of rows) {
    byLabel.set(row.classification, {
      classification: row.classification,
      activeFileCount: Number(row.active_file_count),
      activeBytes: Number(row.active_bytes),
      trashedFileCount: Number(row.trashed_file_count),
      trashedBytes: Number(row.trashed_bytes),
    });
  }

  return CANONICAL_CLASSIFICATIONS.map(
    (classification) =>
      byLabel.get(classification) ?? {
        classification,
        activeFileCount: 0,
        activeBytes: 0,
        trashedFileCount: 0,
        trashedBytes: 0,
      }
  );
}

/**
 * Recomputes ground-truth per-classification counts/bytes from `files` under a
 * tenant-scoped advisory lock, repairs any drift in `tenant_storage_stats`, and
 * optionally records an audit/outbox event.
 */
export async function reconcileTenantStorageStatsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  options?: {
    actor?: OltpAuthUser;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    boss?: PgBoss;
  }
): Promise<ReconcileTenantStorageStatsResult> {
  await sql`SELECT pg_advisory_xact_lock(hashtextextended(${`tenant_storage_stats:${tenantId}`}, 0))`.execute(
    tx
  );

  // Compare and upsert exact BIGINT decimal strings via BigInt (L-1) so >2^53 bytes
  // never round through JS Number and trigger perpetual drift reports.
  type RawBucketStrings = {
    activeFileCount: bigint;
    activeBytes: bigint;
    trashedFileCount: bigint;
    trashedBytes: bigint;
  };
  const zeroRaw = (): RawBucketStrings => ({
    activeFileCount: 0n,
    activeBytes: 0n,
    trashedFileCount: 0n,
    trashedBytes: 0n,
  });
  const toDto = (
    classification: ClassificationLabel,
    raw: RawBucketStrings
  ): ClassificationStorageBucketDto => ({
    classification,
    activeFileCount: Number(raw.activeFileCount),
    activeBytes: Number(raw.activeBytes),
    trashedFileCount: Number(raw.trashedFileCount),
    trashedBytes: Number(raw.trashedBytes),
  });

  const beforeRows = await tx
    .selectFrom('tenant_storage_stats')
    .select([
      'classification',
      'active_file_count',
      'active_bytes',
      'trashed_file_count',
      'trashed_bytes',
    ])
    .where('tenant_id', '=', tenantId)
    .orderBy('classification', 'asc')
    .execute();
  const beforeRawByLabel = new Map<ClassificationLabel, RawBucketStrings>();
  for (const row of beforeRows) {
    beforeRawByLabel.set(row.classification, {
      activeFileCount: BigInt(row.active_file_count),
      activeBytes: BigInt(row.active_bytes),
      trashedFileCount: BigInt(row.trashed_file_count),
      trashedBytes: BigInt(row.trashed_bytes),
    });
  }

  const ancestorActivePred = folderHasNoDeletedAncestorSql('fl.folder_id', 'fl.tenant_id', false);
  const computedRows = await sql<{
    classification: ClassificationLabel;
    active_file_count: string;
    active_bytes: string;
    trashed_file_count: string;
    trashed_bytes: string;
  }>`
    SELECT
      fl.classification,
      COUNT(*) FILTER (
        WHERE fl.deleted_at IS NULL
          AND (fl.folder_id IS NULL OR ${ancestorActivePred})
      )::text AS active_file_count,
      COALESCE(SUM(fl.size_bytes) FILTER (
        WHERE fl.deleted_at IS NULL
          AND (fl.folder_id IS NULL OR ${ancestorActivePred})
      ), 0)::text AS active_bytes,
      COUNT(*) FILTER (
        WHERE fl.deleted_at IS NOT NULL
          OR (fl.folder_id IS NOT NULL AND NOT ${ancestorActivePred})
      )::text AS trashed_file_count,
      COALESCE(SUM(fl.size_bytes) FILTER (
        WHERE fl.deleted_at IS NOT NULL
          OR (fl.folder_id IS NOT NULL AND NOT ${ancestorActivePred})
      ), 0)::text AS trashed_bytes
    FROM files fl
    WHERE fl.tenant_id = ${tenantId}
      AND fl.upload_state = 'active'
    GROUP BY fl.classification
    ORDER BY fl.classification ASC
  `.execute(tx);

  const computedRawByLabel = new Map<ClassificationLabel, RawBucketStrings>();
  for (const r of computedRows.rows) {
    computedRawByLabel.set(r.classification, {
      activeFileCount: BigInt(r.active_file_count),
      activeBytes: BigInt(r.active_bytes),
      trashedFileCount: BigInt(r.trashed_file_count),
      trashedBytes: BigInt(r.trashed_bytes),
    });
  }

  const driftedClassifications: ClassificationLabel[] = [];
  const before: ClassificationStorageBucketDto[] = [];
  const after: ClassificationStorageBucketDto[] = [];
  for (const classification of CANONICAL_CLASSIFICATIONS) {
    const bRaw = beforeRawByLabel.get(classification) ?? zeroRaw();
    const aRaw = computedRawByLabel.get(classification) ?? zeroRaw();
    before.push(toDto(classification, bRaw));
    after.push(toDto(classification, aRaw));
    if (
      bRaw.activeFileCount !== aRaw.activeFileCount ||
      bRaw.activeBytes !== aRaw.activeBytes ||
      bRaw.trashedFileCount !== aRaw.trashedFileCount ||
      bRaw.trashedBytes !== aRaw.trashedBytes
    ) {
      driftedClassifications.push(classification);
    }
  }

  if (driftedClassifications.length > 0) {
    const now = new Date();
    const orderedDrifted = [...driftedClassifications].sort((x, y) => x.localeCompare(y));
    for (const classification of orderedDrifted) {
      const aRaw = computedRawByLabel.get(classification) ?? zeroRaw();
      await tx
        .insertInto('tenant_storage_stats')
        .values({
          tenant_id: tenantId,
          classification,
          active_file_count: aRaw.activeFileCount.toString(),
          active_bytes: aRaw.activeBytes.toString(),
          trashed_file_count: aRaw.trashedFileCount.toString(),
          trashed_bytes: aRaw.trashedBytes.toString(),
          updated_at: now,
        })
        .onConflict((oc) =>
          oc.columns(['tenant_id', 'classification']).doUpdateSet({
            active_file_count: aRaw.activeFileCount.toString(),
            active_bytes: aRaw.activeBytes.toString(),
            trashed_file_count: aRaw.trashedFileCount.toString(),
            trashed_bytes: aRaw.trashedBytes.toString(),
            updated_at: now,
          })
        )
        .execute();
    }
  }

  const reconciled = driftedClassifications.length > 0;
  if (options?.actor) {
    await assertAuditCapacityAvailable(tx, tenantId, options.auditCapacityPolicy);
    const now = new Date();
    const operationId = crypto.randomUUID();
    const scopeSnapshot = {
      tenantId,
      targetType: 'tenant',
      targetId: tenantId,
      actorId: options.actor.id,
      classification: 'internal' as const,
      capturedAt: now.toISOString(),
    };
    await recordAuditLog(tx, {
      tenantId,
      operationId,
      actorId: options.actor.id,
      actorEmail: options.actor.email,
      actorIp: options.actorIp,
      correlationId: options.correlationId ?? null,
      action: 'storage.stats_reconciled',
      targetType: 'tenant',
      targetId: tenantId,
      status: 'allowed',
      metadata: {
        reconciled,
        driftedClassifications,
      },
      scopeSnapshot,
    });
    await enqueueOutboxEvent(
      tx,
      {
        tenantId,
        sink: 'retraced',
        eventType: 'storage.stats_reconciled',
        operationId,
        scopeSnapshot,
        payload: {
          actorId: options.actor.id,
          reconciled,
          driftedClassifications,
          status: 'allowed',
        },
      },
      options.boss,
      { capacityPolicy: options.auditCapacityPolicy }
    );
  }

  return {
    reconciled,
    driftedClassifications,
    before,
    after,
  };
}

export async function getTenantStorageStatsInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string
): Promise<TenantStorageStatsDto> {
  const tenantRow = await tx
    .selectFrom('tenants')
    .select('storage_quota_bytes')
    .where('id', '=', tenantId)
    .executeTakeFirstOrThrow();

  const byClassification = await listTenantClassificationStorageStatsInTx(tx, tenantId);
  let logicalBytes = 0;
  let trashedLogicalBytes = 0;
  let activeFileCount = 0;
  let trashedFileCount = 0;
  for (const bucket of byClassification) {
    logicalBytes += bucket.activeBytes;
    trashedLogicalBytes += bucket.trashedBytes;
    activeFileCount += bucket.activeFileCount;
    trashedFileCount += bucket.trashedFileCount;
  }

  // Compare CAS-backed `file_objects` directly against `storage_blobs` so legacy non-CAS files,
  // Nobita notes, and multi-version files yield accurate `savedBytes` / `dedupRatio` (`H-9`).
  const casLogicalAgg = await sql<{ cas_logical_bytes: string }>`
    SELECT COALESCE(SUM(size_bytes), 0)::text AS cas_logical_bytes
      FROM file_objects
     WHERE tenant_id = ${tenantId}
       AND blob_sha256 IS NOT NULL
  `.execute(tx);

  const blobAgg = await sql<{
    active_bytes: string;
    gc_pending_bytes: string;
    active_count: string;
    gc_pending_count: string;
  }>`
    SELECT
      COALESCE(SUM(size_bytes) FILTER (WHERE ref_count > 0), 0)::text AS active_bytes,
      COALESCE(SUM(size_bytes) FILTER (WHERE ref_count = 0), 0)::text AS gc_pending_bytes,
      COUNT(*) FILTER (WHERE ref_count > 0)::text AS active_count,
      COUNT(*) FILTER (WHERE ref_count = 0)::text AS gc_pending_count
    FROM storage_blobs
    WHERE tenant_id = ${tenantId}
  `.execute(tx);

  const tombstoneAgg = await sql<{ pending_bytes: string }>`
    SELECT COALESCE(SUM(size_bytes), 0)::text AS pending_bytes
      FROM storage_blob_deletions
     WHERE tenant_id = ${tenantId}
       AND status IN ('pending', 'processing', 'failed')
  `.execute(tx);

  const casLogicalBytes = Number(casLogicalAgg.rows[0]?.cas_logical_bytes ?? 0);
  const physicalBlobBytes = Number(blobAgg.rows[0]?.active_bytes ?? 0);
  const gcPendingBytes = Number(blobAgg.rows[0]?.gc_pending_bytes ?? 0);
  const activeBlobCount = Number(blobAgg.rows[0]?.active_count ?? 0);
  const gcPendingBlobCount = Number(blobAgg.rows[0]?.gc_pending_count ?? 0);
  const tombstonePendingBytes = Number(tombstoneAgg.rows[0]?.pending_bytes ?? 0);

  const { savedBytes, dedupRatio } = computeDeduplicationStats({
    logicalBytes: casLogicalBytes,
    physicalBlobBytes,
  });

  return {
    quotaBytes: Number(tenantRow.storage_quota_bytes),
    logicalBytes,
    trashedLogicalBytes,
    casLogicalBytes,
    physicalBlobBytes,
    gcPendingBytes,
    tombstonePendingBytes,
    activeFileCount,
    trashedFileCount,
    activeBlobCount,
    gcPendingBlobCount,
    savedBytes,
    dedupRatio,
    byClassification,
  };
}

export interface DuplicateFileItemDto {
  id: string;
  folderId: string | null;
  name: string;
  sizeBytes: number;
  version: string;
  updatedAt: string;
}

export interface DuplicateGroupDto {
  sha256: string;
  sizeBytes: number;
  count: number;
  reclaimableBytes: number;
  files: DuplicateFileItemDto[];
}

/**
 * Lists exact-match duplicate files visible to the caller.
 * Filters strictly through `filePreviewAuthorizedSql` (and hides quarantined files
 * from non-admin callers) BEFORE grouping by SHA-256 (`SEC-01`).
 */
export async function listAuthorizedDuplicateFilesInTx(
  tx: Transaction<OltpDatabase>,
  caller: OltpAuthUser,
  options?: { limit?: number }
): Promise<DuplicateGroupDto[]> {
  if (caller.status !== 'active') {
    return [];
  }
  const limit = Math.min(Math.max(Math.floor(options?.limit ?? 50), 1), 200);
  const authPred = filePreviewAuthorizedSql('fl', caller.id);
  const quarantineFilter = isTenantAdmin(caller)
    ? sql``
    : sql`AND NOT EXISTS (
            SELECT 1
              FROM file_tags ft
             WHERE ft.tenant_id = fl.tenant_id
               AND ft.file_id = fl.id
               AND ft.tag = 'quarantined'
          )`;

  const rows = await sql<{
    sha256: string;
    size_bytes: string;
    cnt: string;
    id: string;
    folder_id: string | null;
    name: string;
    version: string;
    updated_at: Date;
  }>`
    WITH authorized_files AS (
      SELECT
        lower(fo.content_sha256) AS sha256,
        fo.size_bytes::bigint AS size_bytes,
        fl.id,
        fl.folder_id,
        fl.name,
        fl.version::text AS version,
        fl.updated_at
      FROM files fl
      JOIN file_objects fo
        ON fo.tenant_id = fl.tenant_id
       AND fo.file_id = fl.id
       AND fo.file_version = fl.version
      WHERE fl.tenant_id = ${caller.tenantId}
        AND fl.deleted_at IS NULL
        AND fl.upload_state = 'active'
        AND ${authPred}
        ${quarantineFilter}
    ),
    dup_hashes AS (
      SELECT sha256, MAX(size_bytes) AS size_bytes, COUNT(*) AS cnt
        FROM authorized_files
       GROUP BY sha256
      HAVING COUNT(*) >= 2
       ORDER BY (MAX(size_bytes) * (COUNT(*) - 1)) DESC, sha256 ASC
       LIMIT ${limit}
    ),
    ranked_files AS (
      SELECT
        af.sha256,
        dh.size_bytes,
        dh.cnt,
        af.id,
        af.folder_id,
        af.name,
        af.version,
        af.updated_at,
        ROW_NUMBER() OVER (PARTITION BY af.sha256 ORDER BY af.updated_at DESC, af.id ASC) AS rn
      FROM authorized_files af
      JOIN dup_hashes dh
        ON dh.sha256 = af.sha256
    )
    SELECT
      sha256,
      size_bytes::text AS size_bytes,
      cnt::text AS cnt,
      id,
      folder_id,
      name,
      version,
      updated_at
    FROM ranked_files
    WHERE rn <= ${MAX_DUPLICATE_FILES_PER_GROUP}
    ORDER BY (size_bytes * (cnt - 1)) DESC, sha256 ASC, updated_at DESC, id ASC
  `.execute(tx);

  const byHash = new Map<string, DuplicateGroupDto>();
  for (const r of rows.rows) {
    const sizeBytes = Number(r.size_bytes);
    const totalCount = Number(r.cnt);
    let group = byHash.get(r.sha256);
    if (!group) {
      group = {
        sha256: r.sha256,
        sizeBytes,
        count: totalCount,
        reclaimableBytes: sizeBytes * Math.max(0, totalCount - 1),
        files: [],
      };
      byHash.set(r.sha256, group);
    }
    group.files.push({
      id: r.id,
      folderId: r.folder_id,
      name: r.name,
      sizeBytes,
      version: r.version,
      updatedAt: r.updated_at.toISOString(),
    });
  }

  return [...byHash.values()];
}
