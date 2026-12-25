export const OLTP_RETENTION_PURGE_QUEUE = 'oltp.retention.purge';

export type VersionRetentionPolicySource =
  | 'folder_policy'
  | 'classification_policy'
  | 'explicit_backfill';

export type VersionRetentionStatus =
  | 'protected'
  | 'eligible_for_deletion'
  | 'no_guarantee';

export type PurgeJobKind =
  | 'folder_purge'
  | 'bulk_purge'
  | 'version_prune'
  | 'scheduled_trash_purge';

export type PurgeJobStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'partial'
  | 'failed';

export interface RetentionPolicyCandidate {
  policyId: string;
  policyName: string;
  policyVersion: string;
  policySource: Exclude<VersionRetentionPolicySource, 'explicit_backfill'>;
  retentionDays: number;
}

export interface SelectedRetentionSnapshot {
  policyId: string;
  policyName: string;
  policyVersion: string;
  policySource: VersionRetentionPolicySource;
  anchoredAt: Date;
  retainUntil: Date;
}

export interface RetentionGuaranteeScope {
  trashRetentionDays: number;
  trashClockAnchor: 'files.deleted_at (UTC)';
  versionRetentionClockAnchor: 'file_version_retentions.anchored_at (UTC)';
  existingVersionRetroactivity: 'explicit_backfill_only';
  shorteningAllowed: false;
  expiryMeaning: 'eligible_for_deletion_not_deleted';
  oldVersionHandling: 'preserved_until_explicit_prune_or_file_purge_unless_protected';
  restoreAuthorization: {
    versionRestoreRequiredCapabilities: readonly ['item.upload_version', 'item.edit_content'];
    trashRestoreRequiredCapabilities: readonly ['trash.restore'];
    apiTokenAllowed: false;
    readOnlyIntegrationSubjectCanRestoreOrDelete: false;
  };
  storageLifecycleDependency: 'unknown_no_guarantee';
  wormObjectLock: 'not_guaranteed_out_of_scope';
  disasterRecoveryPitr: 'separate_runbook_out_of_scope';
  regulatoryCertification: 'not_certified_out_of_scope';
}

const MS_PER_DAY = 86_400_000;

/**
 * Evaluates retention status at a specific UTC instant (`now`).
 *
 * Boundary semantics (strict inequality):
 * - `now < retainUntil`  => `'protected'`
 * - `now >= retainUntil` => `'eligible_for_deletion'` (distinct from already deleted)
 * - `retainUntil === null` => `'no_guarantee'`
 */
export function evaluateVersionRetentionStatus(
  retainUntil: Date | string | null | undefined,
  now: Date
): VersionRetentionStatus {
  if (retainUntil === null || retainUntil === undefined) {
    return 'no_guarantee';
  }
  const retainMs =
    retainUntil instanceof Date ? retainUntil.getTime() : new Date(retainUntil).getTime();
  const nowMs = now.getTime();
  if (!Number.isFinite(retainMs) || !Number.isFinite(nowMs)) {
    return 'no_guarantee';
  }
  return nowMs < retainMs ? 'protected' : 'eligible_for_deletion';
}

/**
 * Selects the strictest (longest `retainUntil`) retention snapshot for a newly finalized
 * version or an explicit backfill. Never shortens an already-anchored `existingRetainUntil`.
 */
export function selectStrictestRetentionSnapshot(input: {
  anchoredAt: Date;
  candidates: readonly RetentionPolicyCandidate[];
  existingRetainUntil?: Date | null;
  policySourceOverride?: VersionRetentionPolicySource;
}): SelectedRetentionSnapshot | null {
  const anchoredMs = input.anchoredAt.getTime();
  if (!Number.isFinite(anchoredMs)) {
    return null;
  }

  let best: SelectedRetentionSnapshot | null = null;
  for (const candidate of input.candidates) {
    if (!Number.isSafeInteger(candidate.retentionDays) || candidate.retentionDays < 1) {
      continue;
    }
    const retainUntilMs = anchoredMs + candidate.retentionDays * MS_PER_DAY;
    const candidateSnapshot: SelectedRetentionSnapshot = {
      policyId: candidate.policyId,
      policyName: candidate.policyName,
      policyVersion: candidate.policyVersion,
      policySource: input.policySourceOverride ?? candidate.policySource,
      anchoredAt: new Date(anchoredMs),
      retainUntil: new Date(retainUntilMs),
    };
    if (
      !best ||
      candidateSnapshot.retainUntil.getTime() > best.retainUntil.getTime() ||
      (candidateSnapshot.retainUntil.getTime() === best.retainUntil.getTime() &&
        candidateSnapshot.policyId < best.policyId)
    ) {
      best = candidateSnapshot;
    }
  }

  if (!best) {
    return null;
  }
  if (
    input.existingRetainUntil &&
    Number.isFinite(input.existingRetainUntil.getTime()) &&
    best.retainUntil.getTime() <= input.existingRetainUntil.getTime()
  ) {
    return null;
  }
  return best;
}

/**
 * Returns the explicit, machine-readable retention and restore guarantee boundary
 * enforced by `apps/api-oltp` (Issue #4 Step 1).
 */
export function buildRetentionGuaranteeScope(input: {
  trashRetentionDays: number;
}): RetentionGuaranteeScope {
  return {
    trashRetentionDays: input.trashRetentionDays,
    trashClockAnchor: 'files.deleted_at (UTC)',
    versionRetentionClockAnchor: 'file_version_retentions.anchored_at (UTC)',
    existingVersionRetroactivity: 'explicit_backfill_only',
    shorteningAllowed: false,
    expiryMeaning: 'eligible_for_deletion_not_deleted',
    oldVersionHandling: 'preserved_until_explicit_prune_or_file_purge_unless_protected',
    restoreAuthorization: {
      versionRestoreRequiredCapabilities: ['item.upload_version', 'item.edit_content'],
      trashRestoreRequiredCapabilities: ['trash.restore'],
      apiTokenAllowed: false,
      readOnlyIntegrationSubjectCanRestoreOrDelete: false,
    },
    storageLifecycleDependency: 'unknown_no_guarantee',
    wormObjectLock: 'not_guaranteed_out_of_scope',
    disasterRecoveryPitr: 'separate_runbook_out_of_scope',
    regulatoryCertification: 'not_certified_out_of_scope',
  };
}
