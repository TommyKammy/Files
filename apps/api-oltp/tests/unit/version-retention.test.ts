import { describe, expect, it } from 'vitest';
import {
  buildRetentionGuaranteeScope,
  evaluateVersionRetentionStatus,
  selectStrictestRetentionSnapshot,
} from '../../src/domain/version-retention.js';
import { resolveApiTokenRouteRequirement } from '../../src/domain/api-tokens.js';

describe('version retention domain (Issue #4)', () => {
  it('evaluates fixed-clock boundaries strictly (before / exact / after retainUntil)', () => {
    const retainUntil = new Date('2027-01-24T00:00:00.000Z');
    const oneMsBefore = new Date(retainUntil.getTime() - 1);
    const exact = new Date(retainUntil.getTime());
    const oneMsAfter = new Date(retainUntil.getTime() + 1);

    expect(evaluateVersionRetentionStatus(retainUntil, oneMsBefore)).toBe('protected');
    expect(evaluateVersionRetentionStatus(retainUntil, exact)).toBe('eligible_for_deletion');
    expect(evaluateVersionRetentionStatus(retainUntil, oneMsAfter)).toBe('eligible_for_deletion');
    expect(evaluateVersionRetentionStatus(null, exact)).toBe('no_guarantee');
    expect(evaluateVersionRetentionStatus(undefined, exact)).toBe('no_guarantee');
  });

  it('selects the longest retention candidate and never shortens an existing snapshot', () => {
    const anchoredAt = new Date('2026-12-25T00:00:00.000Z');
    const selected = selectStrictestRetentionSnapshot({
      anchoredAt,
      candidates: [
        {
          policyId: 'p-short',
          policyName: 'Short 30d',
          policyVersion: '1',
          policySource: 'classification_policy',
          retentionDays: 30,
        },
        {
          policyId: 'p-long',
          policyName: 'Long 90d',
          policyVersion: '2',
          policySource: 'folder_policy',
          retentionDays: 90,
        },
      ],
    });
    expect(selected).not.toBeNull();
    expect(selected?.policyId).toBe('p-long');
    expect(selected?.policyVersion).toBe('2');
    expect(selected?.policySource).toBe('folder_policy');
    expect(selected?.retainUntil.toISOString()).toBe('2027-03-25T00:00:00.000Z');

    // Shorter candidate cannot overwrite existing longer retainUntil
    const shorter = selectStrictestRetentionSnapshot({
      anchoredAt,
      existingRetainUntil: selected!.retainUntil,
      candidates: [
        {
          policyId: 'p-shorter',
          policyName: 'Shorter 60d',
          policyVersion: '3',
          policySource: 'folder_policy',
          retentionDays: 60,
        },
      ],
    });
    expect(shorter).toBeNull();

    // Longer candidate may extend existing retainUntil
    const extended = selectStrictestRetentionSnapshot({
      anchoredAt,
      existingRetainUntil: selected!.retainUntil,
      candidates: [
        {
          policyId: 'p-ext',
          policyName: 'Extended 180d',
          policyVersion: '4',
          policySource: 'folder_policy',
          retentionDays: 180,
        },
      ],
    });
    expect(extended?.policyId).toBe('p-ext');
    expect(extended?.retainUntil.toISOString()).toBe('2027-06-23T00:00:00.000Z');
  });

  it('publishes explicit guarantee scope marking unknown storage lifecycle and non-WORM boundaries', () => {
    const scope = buildRetentionGuaranteeScope({ trashRetentionDays: 30 });
    expect(scope.trashRetentionDays).toBe(30);
    expect(scope.shorteningAllowed).toBe(false);
    expect(scope.expiryMeaning).toBe('eligible_for_deletion_not_deleted');
    expect(scope.existingVersionRetroactivity).toBe('explicit_backfill_only');
    expect(scope.storageLifecycleDependency).toBe('unknown_no_guarantee');
    expect(scope.wormObjectLock).toBe('not_guaranteed_out_of_scope');
    expect(scope.restoreAuthorization.apiTokenAllowed).toBe(false);
    expect(scope.restoreAuthorization.readOnlyIntegrationSubjectCanRestoreOrDelete).toBe(false);
  });

  it('keeps new restore, prune, purge, and backfill routes default-denied for API tokens', () => {
    expect(resolveApiTokenRouteRequirement('GET', '/v1/oltp/files/f-1/versions')?.anyOf).toEqual([
      'files:versions:read',
    ]);
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/files/f-1/versions/v-1/restore')).toBeNull();
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/files/f-1/versions/prune')).toBeNull();
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/trash/restore')).toBeNull();
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/trash/bulk-purge')).toBeNull();
    expect(resolveApiTokenRouteRequirement('DELETE', '/v1/oltp/folders/fld-1/purge')).toBeNull();
    expect(
      resolveApiTokenRouteRequirement('POST', '/v1/oltp/governance/version-retentions/backfill')
    ).toBeNull();
  });
});
