import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ROUTE_CONCURRENCY_CONTRACTS,
  parseRequiredExpectedTargetVersion,
  parseRequiredExpectedVersion,
  parseRequiredExpectedVersionFromQueryOrBody,
  parseRequiredExpectedVersionString,
  parseRequiredExpectedVersionStringFromQueryOrBody,
  parseRequiredNonNegativeExpectedVersion,
  type ConcurrencyCategory,
} from '../../src/security/concurrency-contracts.js';
import { REQUEST_CONTRACTS } from '../../src/security/request-contracts.js';

const MUTATING_METHOD_RE = /^(POST|PUT|PATCH|DELETE) /;
const VALID_CATEGORIES = new Set<ConcurrencyCategory>([
  'version_required',
  'tx_latest_only',
  'create_or_append',
  'precondition_fixed',
]);

describe('ROUTE_CONCURRENCY_CONTRACTS (C-06d / Issue #47)', () => {
  it('maps every mutating route in REQUEST_CONTRACTS 1-to-1 with no missing or stale keys', () => {
    const mutatingKeys = [...REQUEST_CONTRACTS.keys()]
      .filter((key) => MUTATING_METHOD_RE.test(key))
      .sort();
    const mappedKeys = [...ROUTE_CONCURRENCY_CONTRACTS.keys()].sort();

    expect(mappedKeys).toEqual(mutatingKeys);
    expect(mutatingKeys.length).toBe(102);

    let versionRequiredCount = 0;
    let preconditionFixedCount = 0;
    let txLatestOnlyCount = 0;
    let createOrAppendCount = 0;
    for (const [routeKey, contract] of ROUTE_CONCURRENCY_CONTRACTS.entries()) {
      expect(VALID_CATEGORIES.has(contract.category), `${routeKey} category`).toBe(true);
      expect(contract.precondition.trim().length, `${routeKey} precondition`).toBeGreaterThan(0);
      if (contract.category === 'version_required') {
        versionRequiredCount += 1;
        expect(contract.versionField, `${routeKey} versionField`).toBeTruthy();
        expect(contract.versionSource, `${routeKey} versionSource`).toBeTruthy();
        expect(contract.versionTarget, `${routeKey} versionTarget`).toBeTruthy();
      } else if (contract.category === 'precondition_fixed') {
        preconditionFixedCount += 1;
      } else if (contract.category === 'tx_latest_only') {
        txLatestOnlyCount += 1;
      } else {
        createOrAppendCount += 1;
      }
    }
    expect(versionRequiredCount).toBe(37);
    expect(preconditionFixedCount).toBe(28);
    expect(txLatestOnlyCount).toBe(13);
    expect(createOrAppendCount).toBe(24);
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('POST /v1/oltp/governance/share-grants/:grantId/revoke')?.category).toBe('precondition_fixed');
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('POST /api/share-grants/:grantId/revoke')?.category).toBe('precondition_fixed');
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('POST /api/permissions')?.category).toBe('version_required');
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('PATCH /api/permissions/:permissionId')?.category).toBe('version_required');
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('DELETE /api/permissions/:permissionId')?.category).toBe('version_required');
  });

  it('matches documented route rows in oltp-optimistic-concurrency-contract.md 1-to-1 (R6-P3-01)', () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const runbookPath = path.resolve(
      here,
      '../../../../docs/runbooks/oltp-optimistic-concurrency-contract.md'
    );
    const md = fs.readFileSync(runbookPath, 'utf8');
    const section3Start = md.indexOf('## 3.');
    expect(section3Start).toBeGreaterThan(-1);
    const section3 = md.slice(section3Start);
    const nextSection = section3.slice(5).search(/\n## /);
    const tableBlock = nextSection > -1 ? section3.slice(0, nextSection + 5) : section3;
    const docRoutes = [...tableBlock.matchAll(/^\|\s*`((?:POST|PUT|PATCH|DELETE) [^`]+)`\s*\|/gm)]
      .map((m) => m[1]!)
      .sort();
    const registryRoutes = [...ROUTE_CONCURRENCY_CONTRACTS.keys()].sort();
    expect(docRoutes).toEqual(registryRoutes);
  });

  it('prevents create_or_append classification on unversioned permissions mutations', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const permRepoSrc = fs.readFileSync(
      path.resolve(import.meta.dirname, '../../src/repositories/permission-repository.ts'),
      'utf8'
    );
    const grantStart = permRepoSrc.indexOf('export async function grantOrUpdatePermission');
    const updateStart = permRepoSrc.indexOf('export async function updatePermissionById');
    const revokeStart = permRepoSrc.indexOf('export async function revokePermissionById');
    expect(grantStart).toBeGreaterThan(0);
    expect(updateStart).toBeGreaterThan(grantStart);
    expect(revokeStart).toBeGreaterThan(updateStart);

    const grantBody = permRepoSrc.slice(grantStart, updateStart);
    const updateBody = permRepoSrc.slice(updateStart, revokeStart);
    const revokeBody = permRepoSrc.slice(revokeStart);

    expect(grantBody).toContain('EXPECTED_VERSION_REQUIRED');
    expect(grantBody).toContain('updatePermissionRoleOptimisticallyInTx');
    expect(grantBody).toContain('expectedVersion: existing.version');
    expect(updateBody).toContain('EXPECTED_VERSION_REQUIRED');
    expect(updateBody).toContain('updatePermissionRoleOptimisticallyInTx');
    expect(updateBody).toContain('expectedVersion: perm.version');
    expect(revokeBody).toContain('EXPECTED_VERSION_REQUIRED');
    expect(revokeBody).toContain('deletePermissionRowOptimisticallyInTx');
    expect(revokeBody).toContain('expectedVersion: perm.version');
    expect(ROUTE_CONCURRENCY_CONTRACTS.get('POST /api/permissions')?.category).not.toBe('create_or_append');
  });

  it('keeps expectedVersion out of AccessKit writable sets', async () => {
    const keysMod = await import('../../src/security/request-contract-keys.js');
    expect(keysMod.TENANT_POLICY_WRITABLE_KEYS.has('expectedVersion')).toBe(false);
    expect(keysMod.DLP_RULE_WRITABLE_KEYS.has('expectedVersion')).toBe(false);
    expect(keysMod.FOLDER_AI_POLICY_PUT_KEYS.has('expectedVersion')).toBe(false);
    expect(keysMod.TIMELINE_COMMENT_EDIT_KEYS.has('expectedVersion')).toBe(false);
  });
});

describe('strict required-version parsers', () => {
  it('parseRequiredExpectedVersion rejects missing and invalid values and accepts positive ints/strings', () => {
    expect(parseRequiredExpectedVersion(undefined)).toEqual({
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
      message: 'expectedVersion is required',
    });
    expect(parseRequiredExpectedVersion(null)).toMatchObject({ ok: false, code: 'EXPECTED_VERSION_REQUIRED' });
    expect(parseRequiredExpectedVersion('')).toMatchObject({ ok: false, code: 'EXPECTED_VERSION_REQUIRED' });
    expect(parseRequiredExpectedVersion(0)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion(-1)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion(1.5)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion('01')).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion('abc')).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion(true)).toMatchObject({ ok: false, code: 'INVALID_REQUEST' });
    expect(parseRequiredExpectedVersion(1)).toEqual({ ok: true, value: 1 });
    expect(parseRequiredExpectedVersion('42')).toEqual({ ok: true, value: 42 });
    expect(parseRequiredExpectedVersion(' 7 ')).toEqual({ ok: true, value: 7 });
  });

  it('parseRequiredNonNegativeExpectedVersion allows 0 (create-only) and rejects negatives', () => {
    expect(parseRequiredNonNegativeExpectedVersion(undefined)).toMatchObject({
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
    });
    expect(parseRequiredNonNegativeExpectedVersion(0)).toEqual({ ok: true, value: 0 });
    expect(parseRequiredNonNegativeExpectedVersion('0')).toEqual({ ok: true, value: 0 });
    expect(parseRequiredNonNegativeExpectedVersion(3)).toEqual({ ok: true, value: 3 });
    expect(parseRequiredNonNegativeExpectedVersion(-1)).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseRequiredNonNegativeExpectedVersion('00')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
  });

  it('parseRequiredExpectedVersionString and parseRequiredExpectedTargetVersion return canonical digit strings', () => {
    expect(parseRequiredExpectedVersionString(5)).toEqual({ ok: true, value: '5' });
    expect(parseRequiredExpectedVersionString('12')).toEqual({ ok: true, value: '12' });
    expect(parseRequiredExpectedTargetVersion(undefined)).toEqual({
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
      message: 'expectedTargetVersion is required',
    });
    expect(parseRequiredExpectedTargetVersion('3')).toEqual({ ok: true, value: '3' });
  });

  it('parseRequiredExpectedVersionFromQueryOrBody handles matching, missing, and conflicting sources', () => {
    expect(parseRequiredExpectedVersionFromQueryOrBody(undefined, undefined)).toMatchObject({
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
    });
    expect(parseRequiredExpectedVersionFromQueryOrBody('3', undefined)).toEqual({ ok: true, value: 3 });
    expect(parseRequiredExpectedVersionFromQueryOrBody(undefined, 3)).toEqual({ ok: true, value: 3 });
    expect(parseRequiredExpectedVersionFromQueryOrBody('3', 3)).toEqual({ ok: true, value: 3 });
    expect(parseRequiredExpectedVersionFromQueryOrBody('3', 4)).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseRequiredExpectedVersionStringFromQueryOrBody('9', '9')).toEqual({
      ok: true,
      value: '9',
    });
    expect(parseRequiredExpectedVersionStringFromQueryOrBody('9', '10')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
  });
});
