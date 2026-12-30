import { performance } from 'node:perf_hooks';
import { OltpDomainError } from '../repositories/folder-repository.js';

export interface DeliveryIoLimiterOptions {
  /** Maximum concurrent outside-transaction delivery reads/inspections. Default: 16. */
  maxConcurrent?: number;
  /** Maximum aggregate estimated in-flight bytes across active deliveries. Default: 256 MiB. */
  maxInFlightBytes?: number;
  /** Maximum number of waiters allowed to queue before fail-closed 503. Default: 32. */
  maxQueued?: number;
  /** Maximum wait time in milliseconds while queued before fail-closed 503. Default: 5000 ms. */
  acquireTimeoutMs?: number;
  /** Optional monotonic clock source in milliseconds (for deterministic unit tests). */
  now?: () => number;
}

export interface DeliveryIoLimiterStats {
  active: number;
  inFlightBytes: number;
  queued: number;
}

interface QueuedWaiter {
  weight: number;
  oversized: boolean;
  deadlineMs: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (release: () => void) => void;
  reject: (err: Error) => void;
}

export const DEFAULT_DELIVERY_MAX_CONCURRENT = 16;
export const DEFAULT_DELIVERY_MAX_IN_FLIGHT_BYTES = 256 * 1024 * 1024;
export const DEFAULT_DELIVERY_MAX_QUEUED = 32;
export const DEFAULT_DELIVERY_ACQUIRE_TIMEOUT_MS = 5_000;
export const MAX_DELIVERY_ACQUIRE_TIMEOUT_MS = 2_147_483_647;

function assertSafeIntInRange(name: string, value: number, min: number, max: number): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(
      `${name} must be a safe integer in [${min}, ${max}], received ${String(value)}`
    );
  }
  return value;
}

/**
 * Bounds concurrent outside-transaction storage reads and full-object content inspections
 * (`P2-R2-02` / `C-07a`), replacing the implicit DB pool cap removed when Phase 2 moved I/O
 * outside PostgreSQL transactions.
 */
export class DeliveryIoLimiter {
  private readonly maxConcurrent: number;
  private readonly maxInFlightBytes: number;
  private readonly maxQueued: number;
  private readonly acquireTimeoutMs: number;
  private readonly now: () => number;
  private active = 0;
  private inFlightBytes = 0;
  private oversizedActive = false;
  private readonly queue: QueuedWaiter[] = [];

  constructor(options: DeliveryIoLimiterOptions = {}) {
    this.maxConcurrent = assertSafeIntInRange(
      'maxConcurrent',
      options.maxConcurrent ?? DEFAULT_DELIVERY_MAX_CONCURRENT,
      1,
      Number.MAX_SAFE_INTEGER
    );
    this.maxInFlightBytes = assertSafeIntInRange(
      'maxInFlightBytes',
      options.maxInFlightBytes ?? DEFAULT_DELIVERY_MAX_IN_FLIGHT_BYTES,
      1,
      Number.MAX_SAFE_INTEGER
    );
    this.maxQueued = assertSafeIntInRange(
      'maxQueued',
      options.maxQueued ?? DEFAULT_DELIVERY_MAX_QUEUED,
      0,
      Number.MAX_SAFE_INTEGER
    );
    this.acquireTimeoutMs = assertSafeIntInRange(
      'acquireTimeoutMs',
      options.acquireTimeoutMs ?? DEFAULT_DELIVERY_ACQUIRE_TIMEOUT_MS,
      1,
      MAX_DELIVERY_ACQUIRE_TIMEOUT_MS
    );
    this.now = options.now ?? (() => performance.now());
  }

  getStats(): DeliveryIoLimiterStats {
    return {
      active: this.active,
      inFlightBytes: this.inFlightBytes,
      queued: this.queue.length,
    };
  }

  async acquire(estimatedBytes: number): Promise<() => void> {
    // Evict expired waiters before checking admission or queue capacity (`P2-R4-01`).
    this.drainQueue();

    const normalized = Number.isFinite(estimatedBytes) ? Math.max(0, Math.trunc(estimatedBytes)) : 0;
    // Track oversized requests explicitly so a single valid file larger than `maxInFlightBytes`
    // can execute exclusively when `active === 0` without deadlocking while blocking all peers,
    // including zero-byte range/EOF requests (`P3-R3-01`).
    const oversized = normalized > this.maxInFlightBytes;
    const weight = Math.min(normalized, this.maxInFlightBytes);

    if (this.queue.length === 0 && this.canAdmit(weight, oversized)) {
      this.active += 1;
      this.inFlightBytes += weight;
      if (oversized) this.oversizedActive = true;
      return this.makeRelease(weight, oversized);
    }

    if (this.queue.length >= this.maxQueued) {
      throw this.capacityError();
    }

    return new Promise<() => void>((resolve, reject) => {
      const waiter: QueuedWaiter = {
        weight,
        oversized,
        deadlineMs: this.now() + this.acquireTimeoutMs,
        timer: setTimeout(() => {
          const idx = this.queue.indexOf(waiter);
          if (idx !== -1) {
            this.queue.splice(idx, 1);
            reject(this.capacityError());
            // P2-R3-01: immediately admit eligible waiters behind an expired FIFO head.
            this.drainQueue();
          }
        }, this.acquireTimeoutMs),
        resolve,
        reject,
      };
      waiter.timer.unref?.();
      this.queue.push(waiter);
    });
  }

  private canAdmit(weight: number, oversized: boolean): boolean {
    if (this.oversizedActive || this.active >= this.maxConcurrent) return false;
    if (oversized) return this.active === 0;
    return this.active === 0 || this.inFlightBytes + weight <= this.maxInFlightBytes;
  }

  private makeRelease(weight: number, oversized: boolean): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      this.inFlightBytes -= weight;
      if (oversized) this.oversizedActive = false;
      this.drainQueue();
    };
  }

  private drainQueue(): void {
    while (this.queue.length > 0) {
      const next = this.queue[0]!;
      // P2-R4-01: never grant a permit to a waiter whose monotonic deadline has elapsed, even if
      // its setTimeout callback has not executed yet (simultaneous expiration or delayed loop).
      if (this.now() >= next.deadlineMs) {
        this.queue.shift();
        clearTimeout(next.timer);
        next.reject(this.capacityError());
        continue;
      }
      if (!this.canAdmit(next.weight, next.oversized)) {
        break;
      }
      this.queue.shift();
      clearTimeout(next.timer);
      this.active += 1;
      this.inFlightBytes += next.weight;
      if (next.oversized) this.oversizedActive = true;
      next.resolve(this.makeRelease(next.weight, next.oversized));
    }
  }

  private capacityError(): OltpDomainError {
    return new OltpDomainError(
      'DELIVERY_CAPACITY_EXCEEDED',
      503,
      'Delivery concurrency or memory budget exceeded; please retry'
    );
  }
}

export const defaultDeliveryIoLimiter = new DeliveryIoLimiter();
