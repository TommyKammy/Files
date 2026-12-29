import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { PostgresQueryCompiler } from 'kysely';
import {
  classifyPolicyTransition,
  computeClampedExpiry,
  computeMaxExpiryCutoff,
  EXTERNAL_SHARE_EXPIRY_MAX_DAYS,
  EXTERNAL_SHARE_EXPIRY_MIN_DAYS,
  isExternalShareExpiryMode,
  MAX_POLICY_CHANGE_REASON_LEN,
  parseExternalShareMaxExpiryDays,
  parseOptionalShareExpiresAt,
  validateExternalShareExpiresAt,
  validatePolicyChangeReason,
} from '../../src/domain/external-share-expiry.js';
import { bumpAffectedPermissionEpochsInTx } from '../../src/repositories/permission-repository.js';

const NOW = new Date('2026-12-28T12:00:00.000Z');
const FUTURE_10D = new Date(NOW.getTime() + 10 * 86_400_000);
const FUTURE_30D = new Date(NOW.getTime() + 30 * 86_400_000);
const FUTURE_30D_PLUS_1MS = new Date(FUTURE_30D.getTime() + 1);
const PAST_1S = new Date(NOW.getTime() - 1000);

describe('external-share-expiry domain (C-03b / Issue #46)', () => {
  it('validates mode and maxDays bounds', () => {
    expect(isExternalShareExpiryMode('required')).toBe(true);
    expect(isExternalShareExpiryMode('optional')).toBe(true);
    expect(isExternalShareExpiryMode('disabled')).toBe(true);
    expect(isExternalShareExpiryMode('always')).toBe(false);
    expect(isExternalShareExpiryMode(null)).toBe(false);

    expect(parseExternalShareMaxExpiryDays(null)).toEqual({ ok: true, value: null });
    expect(parseExternalShareMaxExpiryDays(EXTERNAL_SHARE_EXPIRY_MIN_DAYS)).toEqual({
      ok: true,
      value: 1,
    });
    expect(parseExternalShareMaxExpiryDays(EXTERNAL_SHARE_EXPIRY_MAX_DAYS)).toEqual({
      ok: true,
      value: 3650,
    });
    for (const invalid of [0, -1, 3651, 1.5, '30', true, NaN, Infinity]) {
      expect(parseExternalShareMaxExpiryDays(invalid), String(invalid)).toMatchObject({
        ok: false,
        code: 'INVALID_REQUEST',
      });
    }
  });

  it('parses expiresAt strictly requiring timezone and valid calendar date', () => {
    expect(parseOptionalShareExpiresAt(undefined)).toEqual({
      ok: true,
      provided: false,
      value: null,
    });
    expect(parseOptionalShareExpiresAt(null)).toEqual({
      ok: true,
      provided: true,
      value: null,
    });
    const okZ = parseOptionalShareExpiresAt('2027-01-10T00:00:00.000Z');
    expect(okZ.ok).toBe(true);
    if (okZ.ok) {
      expect(okZ.provided).toBe(true);
      expect(okZ.value?.toISOString()).toBe('2027-01-10T00:00:00.000Z');
    }
    const okOffset = parseOptionalShareExpiresAt('2027-01-10T09:00:00+09:00');
    expect(okOffset.ok).toBe(true);
    if (okOffset.ok) {
      expect(okOffset.value?.toISOString()).toBe('2027-01-10T00:00:00.000Z');
    }

    for (const bad of [
      '',
      '2027-01-10',
      '2027-01-10T00:00:00',
      '2027-02-30T00:00:00Z',
      '2027-01-10T25:00:00Z',
      '2027-01-10T00:00:00+24:00',
      12345,
      {},
    ]) {
      expect(parseOptionalShareExpiresAt(bad), String(bad)).toMatchObject({
        ok: false,
        code: 'INVALID_REQUEST',
      });
    }
  });

  it('enforces required, optional, and disabled modes with exact maxDays boundaries', () => {
    // required mode
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 30 },
        isExternalShare: true,
        expiresAt: null,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXTERNAL_SHARE_EXPIRY_REQUIRED' });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 30 },
        isExternalShare: true,
        expiresAt: NOW,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXPIRY_IN_PAST' });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 30 },
        isExternalShare: true,
        expiresAt: PAST_1S,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXPIRY_IN_PAST' });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 30 },
        isExternalShare: true,
        expiresAt: FUTURE_30D,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 30 },
        isExternalShare: true,
        expiresAt: FUTURE_30D_PLUS_1MS,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX' });
    // required with null maxDays permits far future
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: null },
        isExternalShare: true,
        expiresAt: new Date(NOW.getTime() + 4000 * 86_400_000),
        now: NOW,
      })
    ).toEqual({ ok: true });

    // optional mode
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'optional', maxDays: 30 },
        isExternalShare: true,
        expiresAt: null,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'optional', maxDays: 30 },
        isExternalShare: true,
        expiresAt: FUTURE_10D,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'optional', maxDays: 30 },
        isExternalShare: true,
        expiresAt: FUTURE_30D_PLUS_1MS,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXTERNAL_SHARE_EXPIRY_EXCEEDS_MAX' });

    // disabled mode: rejects explicit expiry, allows preserving existing expiry on unrelated role update (P2-01)
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'disabled', maxDays: null },
        isExternalShare: true,
        expiresAt: null,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'disabled', maxDays: null },
        isExternalShare: true,
        expiresAt: FUTURE_10D,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXTERNAL_SHARE_EXPIRY_DISABLED' });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'disabled', maxDays: null },
        isExternalShare: true,
        expiresAt: FUTURE_10D,
        now: NOW,
        preserveExistingExpiry: true,
      })
    ).toEqual({ ok: true });

    // internal share: always allowed without expiry; rejects past if explicitly set
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 1 },
        isExternalShare: false,
        expiresAt: null,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 1 },
        isExternalShare: false,
        expiresAt: FUTURE_30D,
        now: NOW,
      })
    ).toEqual({ ok: true });
    expect(
      validateExternalShareExpiresAt({
        policy: { mode: 'required', maxDays: 1 },
        isExternalShare: false,
        expiresAt: NOW,
        now: NOW,
      })
    ).toMatchObject({ ok: false, code: 'EXPIRY_IN_PAST' });
  });

  it('classifies policy transitions accurately and rejects disabled+maxDays', () => {
    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 30 },
        { mode: 'disabled', maxDays: 10 }
      )
    ).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });

    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 30 },
        { mode: 'optional', maxDays: 30 }
      )
    ).toMatchObject({
      ok: true,
      changed: true,
      requiresReason: true,
      isRelaxing: true,
      isTightening: false,
    });

    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 30 },
        { mode: 'disabled', maxDays: null }
      )
    ).toMatchObject({
      ok: true,
      changed: true,
      requiresReason: true,
      isRelaxing: true,
      isTightening: false,
    });

    expect(
      classifyPolicyTransition(
        { mode: 'optional', maxDays: 60 },
        { mode: 'required', maxDays: 30 }
      )
    ).toMatchObject({
      ok: true,
      changed: true,
      requiresReason: false,
      switchedToRequired: true,
      shortenedMaxDays: true,
      isTightening: true,
      isRelaxing: false,
    });

    // Optional -> disabled does not require reason (only relaxing FROM required does)
    expect(
      classifyPolicyTransition(
        { mode: 'optional', maxDays: 30 },
        { mode: 'disabled', maxDays: null }
      )
    ).toMatchObject({
      ok: true,
      requiresReason: false,
      isRelaxing: true,
      isTightening: false,
    });

    // Shortening maxDays within same mode
    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 60 },
        { mode: 'required', maxDays: 14 }
      )
    ).toMatchObject({
      ok: true,
      requiresReason: false,
      switchedToRequired: false,
      shortenedMaxDays: true,
      isTightening: true,
    });

    // Relaxing maxDays within required mode MUST require reason (P2-05)
    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 7 },
        { mode: 'required', maxDays: 30 }
      )
    ).toMatchObject({
      ok: true,
      changed: true,
      requiresReason: true,
      isRelaxing: true,
      isTightening: false,
    });
    expect(
      classifyPolicyTransition(
        { mode: 'required', maxDays: 7 },
        { mode: 'required', maxDays: null }
      )
    ).toMatchObject({
      ok: true,
      changed: true,
      requiresReason: true,
      isRelaxing: true,
      isTightening: false,
    });
  });

  it('validates change reason and clamps expiry without extending earlier timestamps', () => {
    expect(validatePolicyChangeReason(undefined, true)).toMatchObject({
      ok: false,
      code: 'POLICY_CHANGE_REASON_REQUIRED',
    });
    expect(validatePolicyChangeReason('   ', true)).toMatchObject({
      ok: false,
      code: 'POLICY_CHANGE_REASON_REQUIRED',
    });
    expect(validatePolicyChangeReason('  Temporary audit exception  ', true)).toEqual({
      ok: true,
      value: 'Temporary audit exception',
    });
    expect(
      validatePolicyChangeReason('x'.repeat(MAX_POLICY_CHANGE_REASON_LEN + 1), true)
    ).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(validatePolicyChangeReason('bad\u0000text', false)).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(validatePolicyChangeReason(undefined, false)).toEqual({ ok: true, value: null });

    const cutoff = computeMaxExpiryCutoff(NOW, 14);
    const earlier = new Date(NOW.getTime() + 5 * 86_400_000);
    const later = new Date(NOW.getTime() + 30 * 86_400_000);
    expect(computeClampedExpiry(null, cutoff)).toBeNull();
    expect(computeClampedExpiry(earlier, cutoff)?.toISOString()).toBe(earlier.toISOString());
    expect(computeClampedExpiry(later, cutoff)?.toISOString()).toBe(cutoff.toISOString());
  });

  it('R2-P2-04: avoids unbounded IN lists and spread pushes in updateExternalShareExpiryPolicy', () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const govSrc = fs.readFileSync(
      path.resolve(here, '../../src/repositories/governance-repository.ts'),
      'utf8'
    );
    const fnStart = govSrc.indexOf('export async function updateExternalShareExpiryPolicy(');
    expect(fnStart).toBeGreaterThan(-1);
    const fnBody = govSrc.slice(fnStart);
    expect(fnBody).not.toMatch(/\.where\([^)]*,\s*['"]in['"]/);
    expect(fnBody).not.toMatch(/\.push\(\.\.\./);
    expect(fnBody).toContain('WITH locked AS MATERIALIZED');
    expect(fnBody).toContain('ANY(');
    expect(fnBody).toContain('SYNC_CHANGE_INSERT_CHUNK_SIZE');
  });

  it('R7-P2-03: bumpAffectedPermissionEpochsInTx handles 150,000 pre-locked IDs without RangeError using chunked set-based updates', async () => {
    const ids = Array.from({ length: 150_000 }, (_, i) => `u-${String(i).padStart(6, '0')}`);
    const executedSql: Array<{ sql: string; params: readonly unknown[] }> = [];
    let tenantUpdateCalled = 0;

    const compiler = new PostgresQueryCompiler();
    const fakeTx = {
      getExecutor: () => ({
        transformQuery: (node: unknown) => node,
        compileQuery: (
          node: Parameters<typeof compiler.compileQuery>[0],
          queryId: Parameters<typeof compiler.compileQuery>[1]
        ) => compiler.compileQuery(node, queryId),
        executeQuery: async (compiled: { sql: string; parameters: readonly unknown[] }) => {
          executedSql.push({ sql: compiled.sql, params: compiled.parameters });
          return { rows: [] };
        },
        transformResult: async (res: unknown) => res,
      }),
      updateTable: (table: string) => {
        if (table === 'tenants') {
          return {
            set: () => ({
              where: () => ({
                execute: async () => {
                  tenantUpdateCalled += 1;
                },
              }),
            }),
          };
        }
        throw new Error(`Unexpected per-row updateTable(${table}) call`);
      },
    } as unknown as Parameters<typeof bumpAffectedPermissionEpochsInTx>[0];

    await bumpAffectedPermissionEpochsInTx(fakeTx, 'tenant-1', 'group', 'group-1', NOW, ids);

    expect(executedSql).toHaveLength(15);
    for (const q of executedSql) {
      expect(q.sql).toContain('UPDATE users');
      expect(q.sql).toContain('ANY(');
      const idArray = q.params.find((p) => Array.isArray(p)) as string[] | undefined;
      expect(idArray).toBeDefined();
      expect(idArray!.length).toBeLessThanOrEqual(10_000);
    }
    const totalUpdated = executedSql.reduce((sum, q) => {
      const idArray = q.params.find((p) => Array.isArray(p)) as string[];
      return sum + idArray.length;
    }, 0);
    expect(totalUpdated).toBe(150_000);
    expect(tenantUpdateCalled).toBe(1);
  });
});
