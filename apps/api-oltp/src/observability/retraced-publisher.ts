import type { OutboxEventRow } from '../db/types.js';
import type { AuditScopeSnapshot, OutboxRetryReason, OutboxSinkResult } from './audit-types.js';
import { sanitizeTelemetryAttributes, sanitizeTelemetryString } from './telemetry-sanitizer.js';

export type RetracedCrud = 'c' | 'r' | 'u' | 'd';

export interface RetracedEventPayload {
  readonly action: string;
  readonly crud: RetracedCrud;
  readonly external_id: string;
  readonly group: { readonly id: string };
  readonly actor: { readonly id: string; readonly name: string };
  readonly target: { readonly id: string; readonly type: string };
  readonly created: string;
  readonly is_anonymous: false;
  readonly is_failure: boolean;
  readonly fields: Readonly<Record<string, string>>;
  readonly component: string;
  readonly version?: string;
}

export interface RetracedPublisherOptions {
  baseUrl: string;
  projectId: string;
  token: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  maxConcurrent?: number;
  component?: string;
  version?: string;
}

export interface RetracedViewerTokenRequest {
  tenantId: string;
  actorId: string;
  targetType?: string;
  targetId?: string;
  ttlSeconds?: number;
  signal?: AbortSignal;
}

export interface RetracedViewerTokenResponse {
  token: string;
  expiresAt: string | null;
  ttlSeconds: number | null;
  expiryEnforced: boolean;
}

export interface RetracedPublisher {
  readonly baseUrl: string;
  readonly projectId: string;
  publishEvent(
    event: OutboxEventRow,
    opts?: { signal?: AbortSignal }
  ): Promise<OutboxSinkResult>;
  issueViewerToken(
    req: RetracedViewerTokenRequest
  ): Promise<RetracedViewerTokenResponse>;
  asOutboxSink(): (
    event: OutboxEventRow,
    opts?: { signal?: AbortSignal }
  ) => Promise<OutboxSinkResult>;
}

const BASE_URL_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?$/;
const OPAQUE_RECEIPT_RE = /^[\x21-\x7e]{1,256}$/;
const RETRY_AFTER_RE = /^[0-9]{1,6}$/;
const MAX_RETRY_AFTER_S = 86_400;
const MAX_RESPONSE_BYTES = 64 * 1024;

/**
 * Qualifies Retraced target IDs with tenant + targetType + percent-encoding so
 * different tenants or resource types can never collide on Retraced target metadata.
 */
export function retracedTargetIdOf(scope: {
  readonly tenantId: string;
  readonly targetType: string;
  readonly targetId: string;
}): string {
  const part = (v: string): string => v.replaceAll('%', '%25').replaceAll('/', '%2F');
  return `${part(scope.tenantId)}/${part(scope.targetType)}/${part(scope.targetId)}`;
}

export interface RetracedStoredEventLike {
  readonly id?: string;
  readonly external_id?: string | null;
  readonly created?: string | null;
  readonly received?: string | null;
  readonly fields?: Readonly<Record<string, unknown>> | null;
}

/**
 * Deterministic reader-side deduplication for Retraced events.
 * Stock Retraced (`createEvent`) generates a fresh event ID on retries rather
 * than enforcing uniqueness on `external_id`, so Retraced consumers deduplicate
 * logically identical retries by `fields.eventId` / `external_id` (keeping the
 * earliest recorded occurrence).
 */
export function deduplicateRetracedEvents<T extends RetracedStoredEventLike>(
  events: readonly T[]
): T[] {
  const ordered = [...events].sort((a, b) => {
    const aTime = String(a.received ?? a.created ?? '');
    const bTime = String(b.received ?? b.created ?? '');
    if (aTime !== bTime) return aTime.localeCompare(bTime);
    return String(a.id ?? '').localeCompare(String(b.id ?? ''));
  });

  const validDedupId = (v: unknown): string | undefined =>
    typeof v === 'string' && v.length > 0 && v !== '[REDACTED]' ? v : undefined;

  const seen = new Set<string>();
  const deduped: T[] = [];
  for (const ev of ordered) {
    const fieldEventId =
      ev.fields && typeof ev.fields === 'object' ? validDedupId(ev.fields.eventId) : undefined;
    const key = validDedupId(ev.external_id) ?? fieldEventId ?? validDedupId(ev.id);
    if (!key) {
      deduped.push(ev);
      continue;
    }
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    deduped.push(ev);
  }
  return deduped;
}

/**
 * Fail-closed CRUD classification from host audit/outbox event type.
 */
export function resolveRetracedCrud(eventType: string): RetracedCrud | undefined {
  const suffix = eventType.trim().toLowerCase().split('.').pop();
  switch (suffix) {
    case 'create':
    case 'created':
    case 'issue':
    case 'issued':
    case 'submit':
    case 'submitted':
    case 'publish':
    case 'published':
    case 'request':
    case 'requested':
    case 'upload':
    case 'uploaded':
    case 'grant':
    case 'granted':
    case 'attachment_uploaded':
    case 'classification_suggested':
    case 'classification_job_queued':
    case 'jit_provision':
    case 'oidc_login':
    case 'dev_login':
    case 'token_created':
    case 'user_created':
    case 'group_created':
      return 'c';
    case 'read':
    case 'view':
    case 'viewed':
    case 'search':
    case 'export':
    case 'exported':
    case 'download':
    case 'downloaded':
    case 'preview':
    case 'previewed':
    case 'denied':
    case 'read_denied':
    case 'download_denied':
      return 'r';
    case 'update':
    case 'updated':
    case 'renamed':
    case 'edit':
    case 'edited':
    case 'move':
    case 'moved':
    case 'redrive':
    case 'activate':
    case 'commit':
    case 'committed':
    case 'refuse':
    case 'refused':
    case 'reject':
    case 'rejected':
    case 'expire':
    case 'expired':
    case 'approve':
    case 'approved':
    case 'decide':
    case 'decided':
    case 'classification_disabled':
    case 'budget_exceeded':
    case 'egress_blocked':
    case 'classification_failed':
    case 'concurrency_limited':
    case 'classification_auto_applied':
    case 'classification_suggestion_accepted':
    case 'classification_suggestion_rejected':
    case 'classification_updated':
    case 'classification_rejected':
    case 'classification_job_skipped':
    case 'classification_job_deferred':
    case 'classification_job_completed':
    case 'classification_job_failed':
    case 'policy_upserted':
    case 'role_sync':
    case 'released':
    case 'purge_blocked':
    case 'sso_domain_blocked':
    case 'login_suspended_blocked':
    case 'account_link_conflict':
    case 'email_unverified_blocked':
    case 'token_exchange_failed':
    case 'oidc_verification_failed':
    case 'oidc_state_failed':
    case 'oidc_idp_error':
    case 'oidc_provider_blocked':
    case 'oidc_discovery_failed':
    case 'id_token_missing':
    case 'dev_login_failed':
    case 'write_denied':
    case 'upload_denied':
    case 'share_denied':
    case 'move_denied':
    case 'field_write_denied':
    case 'token_rotated':
    case 'rotated':
    case 'user_updated':
    case 'user_suspended':
    case 'group_updated':
    case 'stats_reconciled':
    case 'completed':
    case 'failed':
    case 'backfill':
    case 'backfilled':
    case 'restore':
    case 'restored':
    case 'version_restored':
    case 'version_restore_failed':
    case 'prune_blocked':
      return 'u';
    case 'metadata_read':
    case 'metadata_denied':
      return 'r';
    case 'delete':
    case 'deleted':
    case 'delete_denied':
    case 'purge':
    case 'purged':
    case 'versions_pruned':
    case 'gc_scheduled':
    case 'revoke':
    case 'revoked':
    case 'cancel':
    case 'canceled':
    case 'cancelled':
    case 'suggestion_discarded_stale':
    case 'classification_job_cancelled':
    case 'jobs_cancelled':
    case 'policy_deleted':
    case 'logout':
    case 'token_revoked':
    case 'user_deleted':
    case 'group_deleted':
      return 'd';
    default:
      return undefined;
  }
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

export function extractImmutableScopeSnapshot(
  event: OutboxEventRow
): { ok: true; scope: AuditScopeSnapshot } | { ok: false; reason: 'stored_invalid_scope' } {
  const rawScope =
    event.scope_snapshot_json && typeof event.scope_snapshot_json === 'object'
      ? (event.scope_snapshot_json as Record<string, unknown>)
      : {};
  const payload =
    event.payload_json && typeof event.payload_json === 'object'
      ? (event.payload_json as Record<string, unknown>)
      : {};

  const snapshotTenant = asString(rawScope.tenantId);
  if (snapshotTenant !== undefined && snapshotTenant !== event.tenant_id) {
    return { ok: false, reason: 'stored_invalid_scope' };
  }

  const targetType =
    asString(rawScope.targetType) ??
    asString(payload.targetType) ??
    asString(payload.itemType) ??
    (asString(payload.folderId) ? 'folder' : undefined) ??
    'tenant';

  const targetId =
    asString(rawScope.targetId) ??
    asString(payload.targetId) ??
    asString(payload.itemId) ??
    asString(payload.folderId) ??
    asString(payload.ruleId) ??
    event.tenant_id;

  const classification = asString(rawScope.classification) ?? asString(payload.classification);
  const parentId =
    rawScope.parentId === null
      ? null
      : (asString(rawScope.parentId) ?? asString(payload.parentId));
  const capturedAt =
    asString(rawScope.capturedAt) ??
    (event.created_at instanceof Date ? event.created_at.toISOString() : new Date().toISOString());

  return {
    ok: true,
    scope: {
      tenantId: event.tenant_id,
      targetType,
      targetId,
      ...(classification ? { classification } : {}),
      ...(parentId !== undefined ? { parentId } : {}),
      capturedAt,
    },
  };
}

export function buildRetracedEventPayload(
  event: OutboxEventRow,
  options?: { component?: string; version?: string }
):
  | { ok: true; payload: RetracedEventPayload }
  | { ok: false; reason: 'invalid_event' | 'stored_invalid_scope' } {
  const crud = resolveRetracedCrud(event.event_type);
  if (!crud) {
    return { ok: false, reason: 'invalid_event' };
  }

  const scopeResult = extractImmutableScopeSnapshot(event);
  if (!scopeResult.ok) {
    return scopeResult;
  }
  const { scope } = scopeResult;

  const rawScope =
    event.scope_snapshot_json && typeof event.scope_snapshot_json === 'object'
      ? (event.scope_snapshot_json as Record<string, unknown>)
      : {};
  const payloadObj =
    event.payload_json && typeof event.payload_json === 'object'
      ? (event.payload_json as Record<string, unknown>)
      : {};

  const actorId = asString(payloadObj.actorId) ?? asString(rawScope.actorId) ?? 'system';

  const candidateFields: Record<string, unknown> = {
    eventId: event.id,
    operationId: event.operation_id,
    scopeTenantId: scope.tenantId,
    scopeTargetType: scope.targetType,
    scopeTargetId: scope.targetId,
  };

  if (scope.classification) candidateFields.classification = scope.classification;
  if (scope.parentId !== undefined && scope.parentId !== null) {
    candidateFields.parentId = scope.parentId;
  }
  if (payloadObj.changedFields !== undefined) candidateFields.changedFields = payloadObj.changedFields;
  if (payloadObj.version !== undefined) candidateFields.version = payloadObj.version;
  if (payloadObj.versionId !== undefined) candidateFields.versionId = payloadObj.versionId;
  if (payloadObj.fileVersion !== undefined) candidateFields.fileVersion = payloadObj.fileVersion;
  if (payloadObj.policyVersion !== undefined) candidateFields.policyVersion = payloadObj.policyVersion;
  if (payloadObj.decisionReason !== undefined) candidateFields.decisionReason = payloadObj.decisionReason;
  if (payloadObj.routeId !== undefined && payloadObj.routeId !== null) candidateFields.routeId = payloadObj.routeId;
  if (payloadObj.destinationZone !== undefined && payloadObj.destinationZone !== null) {
    candidateFields.destinationZone = payloadObj.destinationZone;
  }
  if (payloadObj.outcome !== undefined) candidateFields.outcome = payloadObj.outcome;
  if (payloadObj.errorCode !== undefined) candidateFields.errorCode = payloadObj.errorCode;
  if (payloadObj.folderId !== undefined) candidateFields.folderId = payloadObj.folderId;
  if (payloadObj.jobId !== undefined) candidateFields.jobId = payloadObj.jobId;
  if (payloadObj.depth !== undefined) candidateFields.depth = payloadObj.depth;
  if (payloadObj.status !== undefined) candidateFields.status = payloadObj.status;
  if (payloadObj.ruleId !== undefined) candidateFields.ruleId = payloadObj.ruleId;
  if (payloadObj.action !== undefined) candidateFields.action = payloadObj.action;
  if (payloadObj.audience !== undefined) candidateFields.audience = payloadObj.audience;
  if (payloadObj.incidentId !== undefined) candidateFields.incidentId = payloadObj.incidentId;
  if (payloadObj.code !== undefined) candidateFields.code = payloadObj.code;
  if (payloadObj.sourceVersionId !== undefined) {
    candidateFields.sourceVersionId = payloadObj.sourceVersionId;
  }
  if (payloadObj.previousCurrentVersionId !== undefined && payloadObj.previousCurrentVersionId !== null) {
    candidateFields.previousCurrentVersionId = payloadObj.previousCurrentVersionId;
  }
  if (payloadObj.restoredVersionId !== undefined) {
    candidateFields.restoredVersionId = payloadObj.restoredVersionId;
  }
  if (payloadObj.sha256Verified !== undefined) {
    candidateFields.sha256Verified = payloadObj.sha256Verified;
  }
  if (payloadObj.prunedCount !== undefined) candidateFields.prunedCount = payloadObj.prunedCount;
  if (payloadObj.skippedCount !== undefined) candidateFields.skippedCount = payloadObj.skippedCount;
  if (payloadObj.purgedCount !== undefined) candidateFields.purgedCount = payloadObj.purgedCount;
  if (payloadObj.rejectedCount !== undefined) candidateFields.rejectedCount = payloadObj.rejectedCount;
  if (payloadObj.evaluatedVersions !== undefined) {
    candidateFields.evaluatedVersions = payloadObj.evaluatedVersions;
  }
  if (payloadObj.snapshottedCount !== undefined) {
    candidateFields.snapshottedCount = payloadObj.snapshottedCount;
  }
  if (payloadObj.folderDeleted !== undefined) {
    candidateFields.folderDeleted = payloadObj.folderDeleted;
  }
  if (payloadObj.expandsSharingScope !== undefined) {
    candidateFields.expandsSharingScope = payloadObj.expandsSharingScope;
  }

  const scrubbed = sanitizeTelemetryAttributes(candidateFields);
  const fields: Record<string, string> = {};
  for (const [k, v] of Object.entries(scrubbed)) {
    fields[k] = String(v);
  }
  // Preserve host-generated event/operation IDs verbatim without numeric redaction.
  fields.eventId = event.id;
  fields.operationId = event.operation_id;

  const createdIso =
    event.created_at instanceof Date
      ? event.created_at.toISOString()
      : new Date(String(event.created_at)).toISOString();

  const payload: RetracedEventPayload = {
    action: sanitizeTelemetryString(event.event_type, 80),
    crud,
    external_id: event.id,
    group: { id: scope.tenantId },
    actor: { id: actorId, name: actorId },
    target: {
      id: retracedTargetIdOf(scope),
      type: scope.targetType,
    },
    created: createdIso,
    is_anonymous: false,
    is_failure:
      payloadObj.status === 'blocked' ||
      payloadObj.status === 'failed' ||
      payloadObj.status === 'refused',
    fields,
    component: options?.component ?? 'files-api-oltp',
    ...(options?.version ? { version: options.version } : {}),
  };

  return { ok: true, payload };
}

class ConcurrencySemaphore {
  private active = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(private readonly maxConcurrent: number) {}

  async acquire(signal?: AbortSignal): Promise<() => void> {
    if (signal?.aborted) {
      throw new DOMException('Aborted before acquiring concurrency slot', 'AbortError');
    }
    if (this.active < this.maxConcurrent) {
      this.active += 1;
      return () => this.release();
    }

    return new Promise<() => void>((resolve, reject) => {
      const onAbort = () => {
        const idx = this.waiters.indexOf(wake);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new DOMException('Aborted while waiting for concurrency slot', 'AbortError'));
      };
      const wake = () => {
        signal?.removeEventListener('abort', onAbort);
        this.active += 1;
        resolve(() => this.release());
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      this.waiters.push(wake);
    });
  }

  private release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.waiters.shift();
    if (next) {
      next();
    }
  }
}

async function readBoundedResponseText(res: Response): Promise<string | undefined> {
  if (!res.body) return undefined;
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => {});
        return undefined;
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // already released
    }
  }
}

async function discardResponseBody(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // ignore
  }
}

function parseRetryAfterMs(res: Response): number | undefined {
  const raw = res.headers.get('retry-after');
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!RETRY_AFTER_RE.test(trimmed)) return undefined;
  return Math.min(Number(trimmed), MAX_RETRY_AFTER_S) * 1000;
}

function retry(reason: OutboxRetryReason, retryAfterMs?: number): OutboxSinkResult {
  return retryAfterMs !== undefined
    ? { status: 'retry', reason, retryAfterMs }
    : { status: 'retry', reason };
}

export function createRetracedPublisher(
  options: RetracedPublisherOptions
): RetracedPublisher {
  const normalizedBaseUrl = options.baseUrl.trim().replace(/\/+$/, '');
  if (!BASE_URL_RE.test(normalizedBaseUrl)) {
    throw new Error('Invalid Retraced baseUrl');
  }
  const projectId = options.projectId.trim();
  if (!projectId) {
    throw new Error('Retraced projectId is required');
  }
  const token = options.token;
  if (!token) {
    throw new Error('Retraced publisher token is required');
  }

  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = Math.max(100, options.timeoutMs ?? 5_000);
  const semaphore = new ConcurrencySemaphore(Math.max(1, options.maxConcurrent ?? 4));
  const encodedProject = encodeURIComponent(projectId);
  const eventUrl = `${normalizedBaseUrl}/publisher/v1/project/${encodedProject}/event`;

  async function publishEvent(
    event: OutboxEventRow,
    opts?: { signal?: AbortSignal }
  ): Promise<OutboxSinkResult> {
    const built = buildRetracedEventPayload(event, {
      component: options.component,
      version: options.version,
    });
    if (!built.ok) {
      return { status: 'rejected', reason: built.reason };
    }

    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = opts?.signal
      ? AbortSignal.any([opts.signal, timeoutSignal])
      : timeoutSignal;

    let release: (() => void) | undefined;
    try {
      release = await semaphore.acquire(signal);
    } catch {
      return retry(opts?.signal?.aborted ? 'aborted' : 'timeout');
    }

    try {
      const res = await fetchImpl(eventUrl, {
        method: 'POST',
        headers: {
          Authorization: `token=${token}`,
          'Content-Type': 'application/json',
          // Enforce sink-level idempotency when fronted by a proxy supporting Idempotency-Key;
          // stock Retraced v1 falls back to reader-side dedup via `fields.eventId` / `external_id`.
          'Idempotency-Key': event.id,
        },
        body: JSON.stringify(built.payload),
        redirect: 'error',
        signal,
      });

      if (res.status === 200 || res.status === 201) {
        const text = await readBoundedResponseText(res);
        if (text) {
          try {
            const parsed = JSON.parse(text) as { id?: unknown; hash?: unknown };
            const receiptId =
              typeof parsed.id === 'string' && OPAQUE_RECEIPT_RE.test(parsed.id)
                ? parsed.id
                : undefined;
            const receiptHash =
              typeof parsed.hash === 'string' && OPAQUE_RECEIPT_RE.test(parsed.hash)
                ? parsed.hash
                : undefined;
            return {
              status: 'delivered',
              ...(receiptId ? { receiptId } : {}),
              ...(receiptHash ? { receiptHash } : {}),
            };
          } catch {
            return { status: 'delivered' };
          }
        }
        return { status: 'delivered' };
      }

      if (res.status === 409) {
        await discardResponseBody(res);
        return { status: 'delivered', duplicate: true };
      }

      const retryAfterMs = parseRetryAfterMs(res);
      await discardResponseBody(res);

      if (res.status === 429) return retry('rate_limited', retryAfterMs);
      if (res.status === 408 || (res.status >= 500 && res.status <= 599)) {
        return retry('unavailable', retryAfterMs);
      }
      if (res.status === 401 || res.status === 403) return retry('unauthorized');
      if (res.status === 404) return retry('not_found');
      if (res.status === 413) return { status: 'rejected', reason: 'too_large' };
      if (res.status === 400 || res.status === 422) {
        return { status: 'rejected', reason: 'invalid_event' };
      }
      if (res.status >= 400 && res.status <= 499) {
        return { status: 'rejected', reason: 'client_error' };
      }
      return retry('unknown_response');
    } catch (err) {
      if (opts?.signal?.aborted) return retry('aborted');
      if (
        timeoutSignal.aborted ||
        (err instanceof Error && err.name === 'TimeoutError')
      ) {
        return retry('timeout');
      }
      return retry('network');
    } finally {
      release();
    }
  }

  async function issueViewerToken(
    req: RetracedViewerTokenRequest
  ): Promise<RetracedViewerTokenResponse> {
    const params = new URLSearchParams({
      group_id: req.tenantId,
      actor_id: req.actorId,
    });
    if (req.targetType && req.targetId) {
      params.set(
        'target_id',
        retracedTargetIdOf({
          tenantId: req.tenantId,
          targetType: req.targetType,
          targetId: req.targetId,
        })
      );
    }
    if (req.ttlSeconds !== undefined) {
      params.set('ttl_seconds', String(req.ttlSeconds));
    }

    const viewerUrl = `${normalizedBaseUrl}/publisher/v1/project/${encodedProject}/viewertoken?${params.toString()}`;
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = req.signal ? AbortSignal.any([req.signal, timeoutSignal]) : timeoutSignal;

    const release = await semaphore.acquire(signal);
    try {
      const requestSentAt = Date.now();
      const res = await fetchImpl(viewerUrl, {
        method: 'GET',
        headers: {
          Authorization: `token=${token}`,
          Accept: 'application/json',
        },
        redirect: 'error',
        signal,
      });

      if (res.status !== 200 && res.status !== 201) {
        await discardResponseBody(res);
        throw new Error(`Retraced viewer token request failed with status ${res.status}`);
      }

      const text = await readBoundedResponseText(res);
      if (!text) {
        throw new Error('Retraced viewer token response exceeded byte limit or was empty');
      }
      const parsed = JSON.parse(text) as {
        token?: unknown;
        expiresAt?: unknown;
        expires_at?: unknown;
        ttlSeconds?: unknown;
        ttl_seconds?: unknown;
      };
      if (typeof parsed.token !== 'string' || parsed.token.length === 0) {
        throw new Error('Retraced viewer token response missing token');
      }

      const rawExpiresAt = parsed.expiresAt ?? parsed.expires_at;
      const rawTtl = parsed.ttlSeconds ?? parsed.ttl_seconds;
      let expiresAt: string | null = null;
      let ttlSeconds: number | null = null;

      if (typeof rawExpiresAt === 'string' && !Number.isNaN(Date.parse(rawExpiresAt))) {
        const expMs = Date.parse(rawExpiresAt);
        expiresAt = new Date(expMs).toISOString();
        ttlSeconds = Math.max(0, Math.round((expMs - requestSentAt) / 1000));
      }
      if (typeof rawTtl === 'number' && Number.isFinite(rawTtl) && rawTtl > 0) {
        ttlSeconds = Math.floor(rawTtl);
        if (!expiresAt) {
          expiresAt = new Date(requestSentAt + ttlSeconds * 1000).toISOString();
        }
      }

      const expiryEnforced = expiresAt !== null && ttlSeconds !== null && ttlSeconds > 0;
      return {
        token: parsed.token,
        expiresAt: expiryEnforced ? expiresAt : null,
        ttlSeconds: expiryEnforced ? ttlSeconds : null,
        expiryEnforced,
      };
    } finally {
      release();
    }
  }

  return {
    baseUrl: normalizedBaseUrl,
    projectId,
    publishEvent,
    issueViewerToken,
    asOutboxSink: () => publishEvent,
  };
}
