import { describe, expect, it } from 'vitest';
import { DeliveryIoLimiter } from '../../src/security/delivery-io-limiter.js';

describe('DeliveryIoLimiter (P2-R2-02 / C-07a)', () => {
  it('enforces maxConcurrent cap and admits queued waiters FIFO on release', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 2,
      maxInFlightBytes: 1024,
      maxQueued: 2,
      acquireTimeoutMs: 1_000,
    });

    const release1 = await limiter.acquire(10);
    const release2 = await limiter.acquire(10);
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 20, queued: 0 });

    const order: number[] = [];
    const wait3 = limiter.acquire(10).then((rel) => {
      order.push(3);
      return rel;
    });
    const wait4 = limiter.acquire(10).then((rel) => {
      order.push(4);
      return rel;
    });
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 20, queued: 2 });

    release1();
    const release3 = await wait3;
    expect(order).toEqual([3]);
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 20, queued: 1 });

    release2();
    const release4 = await wait4;
    expect(order).toEqual([3, 4]);
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 20, queued: 0 });

    release3();
    release4();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('enforces maxInFlightBytes cap even when active < maxConcurrent', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 4,
      maxInFlightBytes: 100,
      maxQueued: 2,
      acquireTimeoutMs: 1_000,
    });

    const release1 = await limiter.acquire(70);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 70, queued: 0 });

    let entered2 = false;
    const wait2 = limiter.acquire(50).then((rel) => {
      entered2 = true;
      return rel;
    });
    await Promise.resolve();
    expect(entered2).toBe(false);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 70, queued: 1 });

    release1();
    const release2 = await wait2;
    expect(entered2).toBe(true);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 50, queued: 0 });
    release2();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('rejects queue overflow and acquire timeout fail-closed with 503 DELIVERY_CAPACITY_EXCEEDED', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 1,
      maxInFlightBytes: 100,
      maxQueued: 1,
      acquireTimeoutMs: 40,
    });

    const release1 = await limiter.acquire(50);
    const queuedWait = limiter.acquire(50);

    await expect(limiter.acquire(50)).rejects.toMatchObject({
      status: 503,
      code: 'DELIVERY_CAPACITY_EXCEEDED',
    });

    await expect(queuedWait).rejects.toMatchObject({
      status: 503,
      code: 'DELIVERY_CAPACITY_EXCEEDED',
    });
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 50, queued: 0 });
    release1();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('treats double release as idempotent without corrupting counters', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 2,
      maxInFlightBytes: 100,
      maxQueued: 1,
      acquireTimeoutMs: 1_000,
    });

    const release1 = await limiter.acquire(40);
    const release2 = await limiter.acquire(30);
    release1();
    release1();
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 30, queued: 0 });
    release2();
    release2();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('allows a single oversized request when idle without deadlock and blocks peers until released', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 4,
      maxInFlightBytes: 100,
      maxQueued: 1,
      acquireTimeoutMs: 1_000,
    });

    const releaseBig = await limiter.acquire(500);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 100, queued: 0 });

    let enteredSmall = false;
    const waitSmall = limiter.acquire(1).then((rel) => {
      enteredSmall = true;
      return rel;
    });
    await Promise.resolve();
    expect(enteredSmall).toBe(false);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 100, queued: 1 });

    releaseBig();
    const releaseSmall = await waitSmall;
    expect(enteredSmall).toBe(true);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 1, queued: 0 });
    releaseSmall();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('drains eligible waiters immediately when an expired FIFO head times out (P2-R3-01)', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 2,
      maxInFlightBytes: 100,
      maxQueued: 2,
      acquireTimeoutMs: 120,
    });

    const release70 = await limiter.acquire(70);
    const wait50 = limiter.acquire(50);

    await new Promise((r) => setTimeout(r, 60));
    let admitted10 = false;
    const wait10 = limiter.acquire(10).then((rel) => {
      admitted10 = true;
      return rel;
    });
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 70, queued: 2 });

    await expect(wait50).rejects.toMatchObject({
      status: 503,
      code: 'DELIVERY_CAPACITY_EXCEEDED',
    });
    // Without releasing the 70-byte permit, the 10-byte waiter must now be admitted immediately.
    const release10 = await wait10;
    expect(admitted10).toBe(true);
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 80, queued: 0 });

    release10();
    release70();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('preserves exclusive oversized admission against zero-byte peers in both arrival orders (P3-R3-01)', async () => {
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 4,
      maxInFlightBytes: 100,
      maxQueued: 2,
      acquireTimeoutMs: 1_000,
    });

    // Order 1: oversized first, then zero-byte peer must queue until oversized releases.
    const releaseBig1 = await limiter.acquire(500);
    let zeroEntered = false;
    const waitZero1 = limiter.acquire(0).then((rel) => {
      zeroEntered = true;
      return rel;
    });
    await Promise.resolve();
    expect(zeroEntered).toBe(false);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 100, queued: 1 });

    releaseBig1();
    const releaseZero1 = await waitZero1;
    expect(zeroEntered).toBe(true);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 0, queued: 0 });

    // Order 2: zero-byte peer first, then oversized must queue until zero-byte releases.
    let bigEntered = false;
    const waitBig2 = limiter.acquire(500).then((rel) => {
      bigEntered = true;
      return rel;
    });
    await Promise.resolve();
    expect(bigEntered).toBe(false);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 0, queued: 1 });

    releaseZero1();
    const releaseBig2 = await waitBig2;
    expect(bigEntered).toBe(true);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 100, queued: 0 });

    releaseBig2();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('rejects all simultaneously expired waiters without admitting followers (P2-R4-01)', async () => {
    let clock = 0;
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 4,
      maxInFlightBytes: 256,
      maxQueued: 3,
      acquireTimeoutMs: 100,
      now: () => clock,
    });

    const release200 = await limiter.acquire(200);
    const wait300 = limiter.acquire(300);
    const wait0 = limiter.acquire(0);
    const wait32 = limiter.acquire(32);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 200, queued: 3 });

    // Advance monotonic clock past all 3 deadlines before any timer callback fires, then drain via acquire.
    clock = 100;
    const releaseFresh = await limiter.acquire(10);
    await expect(wait300).rejects.toMatchObject({ status: 503, code: 'DELIVERY_CAPACITY_EXCEEDED' });
    await expect(wait0).rejects.toMatchObject({ status: 503, code: 'DELIVERY_CAPACITY_EXCEEDED' });
    await expect(wait32).rejects.toMatchObject({ status: 503, code: 'DELIVERY_CAPACITY_EXCEEDED' });
    expect(limiter.getStats()).toEqual({ active: 2, inFlightBytes: 210, queued: 0 });

    releaseFresh();
    release200();
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('rejects an expired waiter on release instead of granting a late permit (P2-R4-01)', async () => {
    let clock = 0;
    const limiter = new DeliveryIoLimiter({
      maxConcurrent: 1,
      maxInFlightBytes: 100,
      maxQueued: 1,
      acquireTimeoutMs: 50,
      now: () => clock,
    });

    const release100 = await limiter.acquire(100);
    const waitOversized = limiter.acquire(500);
    expect(limiter.getStats()).toEqual({ active: 1, inFlightBytes: 100, queued: 1 });

    // Simulate a delayed event loop where release runs after deadline before the timeout callback.
    clock = 60;
    release100();

    await expect(waitOversized).rejects.toMatchObject({
      status: 503,
      code: 'DELIVERY_CAPACITY_EXCEEDED',
    });
    expect(limiter.getStats()).toEqual({ active: 0, inFlightBytes: 0, queued: 0 });
  });

  it('rejects non-finite, non-integer, and out-of-range constructor options (P3-R4-02)', () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 0, -1, 1.5]) {
      expect(() => new DeliveryIoLimiter({ maxConcurrent: bad })).toThrow(RangeError);
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 0, -10, 2.2]) {
      expect(() => new DeliveryIoLimiter({ maxInFlightBytes: bad })).toThrow(RangeError);
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, -1, 0.5]) {
      expect(() => new DeliveryIoLimiter({ maxQueued: bad })).toThrow(RangeError);
    }
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, 0, -1, 1.5, 2_147_483_648]) {
      expect(() => new DeliveryIoLimiter({ acquireTimeoutMs: bad })).toThrow(RangeError);
    }
    expect(() => new DeliveryIoLimiter({ maxQueued: 0, acquireTimeoutMs: 2_147_483_647 })).not.toThrow();
  });
});
