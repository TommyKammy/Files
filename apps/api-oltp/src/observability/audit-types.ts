export interface AuditScopeSnapshot {
  readonly tenantId: string;
  readonly targetType: string;
  readonly targetId: string;
  readonly actorId?: string | null;
  readonly classification?: string;
  readonly parentId?: string | null;
  readonly capturedAt: string;
}

export type OutboxRetryReason =
  | 'network'
  | 'timeout'
  | 'aborted'
  | 'unavailable'
  | 'rate_limited'
  | 'unauthorized'
  | 'not_found'
  | 'sink_error'
  | 'sink_unconfigured'
  | 'unknown_response';

export type OutboxRejectReason =
  | 'invalid_event'
  | 'stored_invalid_scope'
  | 'too_large'
  | 'client_error';

export type OutboxSinkResult =
  | {
      readonly status: 'delivered';
      readonly receiptId?: string;
      readonly receiptHash?: string;
      readonly duplicate?: boolean;
    }
  | {
      readonly status: 'retry';
      readonly reason: OutboxRetryReason;
      readonly retryAfterMs?: number;
    }
  | {
      readonly status: 'rejected';
      readonly reason: OutboxRejectReason;
    };

export interface OutboxCapacityPolicy {
  maxPendingCount: number;
  maxOldestPendingAgeMs: number;
  maxDeadLetterCount: number;
  enforceWriteHalt: boolean;
}

export const DEFAULT_OUTBOX_CAPACITY_POLICY: Readonly<OutboxCapacityPolicy> = Object.freeze({
  maxPendingCount: 10_000,
  maxOldestPendingAgeMs: 3_600_000,
  maxDeadLetterCount: 1_000,
  enforceWriteHalt: true,
});

export type OutboxHaltReason = 'pending_limit' | 'age_limit' | 'dead_letter_limit';

export interface OutboxBacklogStats {
  tenantId: string;
  sink: string;
  pendingCount: number;
  processingCount: number;
  deadLetterCount: number;
  oldestPendingAt: string | null;
  oldestPendingAgeMs: number;
  capacityExceeded: boolean;
  haltReason: OutboxHaltReason | null;
}

export class AuditCapacityExceededError extends Error {
  readonly code = 'AUDIT_CAPACITY_HALT';
  readonly status = 503;
  readonly haltReason: OutboxHaltReason;
  readonly stats: OutboxBacklogStats;

  constructor(haltReason: OutboxHaltReason, stats: OutboxBacklogStats) {
    super(`Audit outbox capacity threshold exceeded (${haltReason})`);
    this.name = 'AuditCapacityExceededError';
    this.haltReason = haltReason;
    this.stats = stats;
  }
}
