import crypto from 'node:crypto';
import type { AiClassificationMode, TenantAiPolicy } from './ai-egress-guard.js';
import { pickStricterClassification, type ClassificationLabel } from './capabilities.js';

export const OLTP_AI_CLASSIFY_QUEUE = 'oltp.ai.classify';
export const MAX_ALLOWED_ROUTE_IDS = 32;

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export type FolderClassificationRequirement =
  | 'optional'
  | 'inherit_or_explicit'
  | 'explicit_required';

export type UnsetFallbackAction = 'reject' | 'manual_review';

export type FolderAiMode = 'inherit' | AiClassificationMode;

export type UploadClassificationStatus =
  | 'classified'
  | 'queued_for_ai'
  | 'manual_review_required'
  | 'unclassified';

export type AiClassificationJobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'skipped_policy'
  | 'skipped_classified'
  | 'cancelled_revoked'
  | 'stale_discarded'
  | 'deferred_policy_unavailable'
  | 'failed';

export interface FolderAiPolicyRecord {
  folderId: string;
  policyVersion: string;
  classificationRequirement: FolderClassificationRequirement;
  unsetFallbackAction: UnsetFallbackAction;
  aiMode: FolderAiMode;
  allowedRouteIds: readonly string[] | null;
  autoEnqueueOnUpload: boolean;
  updatedBy: string | null;
  updatedAt: string;
}

export interface FolderAncestorPolicyNode {
  folderId: string;
  folderName: string;
  folderClassification: ClassificationLabel;
  deletedAt: Date | null;
  policy: FolderAiPolicyRecord | null;
}

export interface EffectiveFolderAiPolicy {
  folderId: string;
  folderPath: string;
  hasAnyPolicy: boolean;
  hasOwnPolicy: boolean;
  effectiveAiMode: AiClassificationMode;
  aiModeSourceFolderId: string | null;
  effectiveAllowedRouteIds: string[] | null;
  allowedRoutesSourceFolderId: string | null;
  effectiveClassificationRequirement: FolderClassificationRequirement;
  classificationRequirementSourceFolderId: string | null;
  effectiveUnsetFallbackAction: UnsetFallbackAction;
  unsetFallbackSourceFolderId: string | null;
  effectiveAutoEnqueueOnUpload: boolean;
  effectiveClassificationFloor: ClassificationLabel;
  floorSourceFolderId: string | null;
  policyVersion: string;
  policyFingerprint: string;
}

export interface UploadClassificationDecision {
  requestedClassification: ClassificationLabel | null;
  effectiveClassification: ClassificationLabel;
  adjusted: boolean;
  reason: string;
  sourceFolderId: string | null;
  policyVersion: string;
  classificationRequirement: FolderClassificationRequirement;
}

export type UploadClassificationEvaluation =
  | {
      ok: true;
      effectiveClassification: ClassificationLabel;
      classificationStatus: UploadClassificationStatus;
      shouldEnqueueAi: boolean;
      decision: UploadClassificationDecision;
    }
  | {
      ok: false;
      status: 400 | 422;
      code: 'CLASSIFICATION_REQUIRED' | 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION';
      message: string;
      decisionReason: string;
      policyVersion: string;
    };

const AI_MODE_RANK: Readonly<Record<AiClassificationMode, number>> = {
  disabled: 0,
  metadata_only: 1,
  content_excerpt: 2,
};

const REQUIREMENT_RANK: Readonly<Record<FolderClassificationRequirement, number>> = {
  optional: 0,
  inherit_or_explicit: 1,
  explicit_required: 2,
};

export function normalizeAllowedRouteIds(
  raw: unknown
): { ok: true; value: string[] | null } | { ok: false; code: string; message: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: null };
  }
  if (!Array.isArray(raw)) {
    return {
      ok: false,
      code: 'INVALID_ALLOWED_ROUTES',
      message: 'allowedRouteIds must be an array of route IDs or null',
    };
  }
  if (raw.length > MAX_ALLOWED_ROUTE_IDS) {
    return {
      ok: false,
      code: 'INVALID_ALLOWED_ROUTES',
      message: `allowedRouteIds cannot exceed ${MAX_ALLOWED_ROUTE_IDS} entries`,
    };
  }
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') {
      return {
        ok: false,
        code: 'INVALID_ALLOWED_ROUTES',
        message: 'allowedRouteIds entries must be strings',
      };
    }
    const trimmed = item.trim();
    if (trimmed.length === 0 || trimmed.length > 64 || CONTROL_CHAR_RE.test(trimmed)) {
      return {
        ok: false,
        code: 'INVALID_ALLOWED_ROUTES',
        message: 'allowedRouteIds entries must be 1..64 printable characters',
      };
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      unique.push(trimmed);
    }
  }
  unique.sort();
  return { ok: true, value: unique };
}

/**
 * Strictly composes tenant AI ceiling + ancestor chain (`root -> target`) folder classifications
 * and `folder_ai_policies`. Child folders and callers can ONLY tighten, never relax:
 * - AI mode: `min` across tenant ceiling and all explicit folder modes
 * - Allowed routes: `intersection` across all non-null folder route lists (`[]` fails closed)
 * - Classification requirement: `max` (`optional < inherit_or_explicit < explicit_required`)
 * - Unset fallback: `'reject'` overrides `'manual_review'`
 * - Auto-enqueue on upload: `false` when no policy exists (backward compat), else `every`
 * - Classification floor: strictest `folders.classification` across the entire ancestor chain
 */
export function composeEffectiveFolderAiPolicy(input: {
  folderId: string;
  tenantPolicy: Pick<TenantAiPolicy, 'mode'> &
    Partial<
      Pick<
        TenantAiPolicy,
        | 'allowInternalExternalCloud'
        | 'allowPublicExternalCloud'
        | 'approvedExternalRegions'
        | 'autoApplyThreshold'
      >
    >;
  ancestorChain: readonly FolderAncestorPolicyNode[];
}): EffectiveFolderAiPolicy {
  let effectiveAiMode: AiClassificationMode = input.tenantPolicy.mode;
  let aiModeSourceFolderId: string | null = null;

  let effectiveAllowedRouteIds: string[] | null = null;
  let allowedRoutesSourceFolderId: string | null = null;

  let effectiveClassificationRequirement: FolderClassificationRequirement = 'optional';
  let classificationRequirementSourceFolderId: string | null = null;

  let effectiveUnsetFallbackAction: UnsetFallbackAction = 'manual_review';
  let unsetFallbackSourceFolderId: string | null = null;

  let effectiveClassificationFloor: ClassificationLabel = 'unset';
  let floorSourceFolderId: string | null = null;

  let hasAnyPolicy = false;
  let hasOwnPolicy = false;
  let allPoliciesAutoEnqueue = true;
  let policyVersionSum = 0n;

  const folderNames: string[] = [];
  const policyVersionParts: string[] = [];

  for (const node of input.ancestorChain) {
    folderNames.push(node.folderName);

    const nextFloor = pickStricterClassification(
      effectiveClassificationFloor,
      node.folderClassification
    );
    if (nextFloor !== effectiveClassificationFloor) {
      effectiveClassificationFloor = nextFloor;
      floorSourceFolderId = node.folderId;
    }

    const policy = node.policy;
    if (!policy) continue;

    hasAnyPolicy = true;
    if (node.folderId === input.folderId) {
      hasOwnPolicy = true;
    }
    policyVersionSum += BigInt(policy.policyVersion);
    policyVersionParts.push(`${node.folderId}@${policy.policyVersion}`);

    if (!policy.autoEnqueueOnUpload) {
      allPoliciesAutoEnqueue = false;
    }

    if (policy.aiMode !== 'inherit') {
      if (AI_MODE_RANK[policy.aiMode] < AI_MODE_RANK[effectiveAiMode]) {
        effectiveAiMode = policy.aiMode;
        aiModeSourceFolderId = node.folderId;
      } else if (
        AI_MODE_RANK[policy.aiMode] === AI_MODE_RANK[effectiveAiMode] &&
        aiModeSourceFolderId === null &&
        policy.aiMode === input.tenantPolicy.mode
      ) {
        // Tenant ceiling still governs equally; record folder source only when strictly tighter.
      }
    }

    if (policy.allowedRouteIds !== null) {
      const normalizedSet = new Set(policy.allowedRouteIds.map((r) => r.trim()).filter(Boolean));
      if (effectiveAllowedRouteIds === null) {
        effectiveAllowedRouteIds = [...normalizedSet].sort();
        allowedRoutesSourceFolderId = node.folderId;
      } else {
        const intersected: string[] = effectiveAllowedRouteIds.filter((r: string) =>
          normalizedSet.has(r)
        );
        if (intersected.length < effectiveAllowedRouteIds.length) {
          allowedRoutesSourceFolderId = node.folderId;
        }
        effectiveAllowedRouteIds = intersected;
      }
    }

    if (
      REQUIREMENT_RANK[policy.classificationRequirement] >
      REQUIREMENT_RANK[effectiveClassificationRequirement]
    ) {
      effectiveClassificationRequirement = policy.classificationRequirement;
      classificationRequirementSourceFolderId = node.folderId;
    }

    if (
      policy.classificationRequirement !== 'optional' &&
      policy.unsetFallbackAction === 'reject' &&
      effectiveUnsetFallbackAction !== 'reject'
    ) {
      effectiveUnsetFallbackAction = 'reject';
      unsetFallbackSourceFolderId = node.folderId;
    }
  }

  // Backward compatibility: folders with no policy rows default unset fallback to manual_review
  // (never reject uploads) and disable auto-enqueue.
  if (!hasAnyPolicy) {
    effectiveUnsetFallbackAction = 'manual_review';
    unsetFallbackSourceFolderId = null;
  } else if (effectiveClassificationRequirement === 'optional') {
    // `unsetFallbackAction` only applies to `inherit_or_explicit` or `explicit_required`.
    effectiveUnsetFallbackAction = 'manual_review';
    unsetFallbackSourceFolderId = null;
  }

  const effectiveAutoEnqueueOnUpload =
    hasAnyPolicy && allPoliciesAutoEnqueue && effectiveAiMode !== 'disabled';

  const policyVersion = policyVersionSum.toString();
  const fingerprintInput = JSON.stringify({
    folderId: input.folderId,
    policyVersion,
    policyVersionParts,
    tenantMode: input.tenantPolicy.mode,
    tenantAllowInternalExternalCloud: input.tenantPolicy.allowInternalExternalCloud ?? null,
    tenantAllowPublicExternalCloud: input.tenantPolicy.allowPublicExternalCloud ?? null,
    tenantApprovedExternalRegions: input.tenantPolicy.approvedExternalRegions
      ? [...input.tenantPolicy.approvedExternalRegions].map((r) => r.trim().toLowerCase()).sort()
      : null,
    tenantAutoApplyThreshold: input.tenantPolicy.autoApplyThreshold ?? null,
    effectiveAiMode,
    effectiveAllowedRouteIds,
    effectiveClassificationRequirement,
    effectiveUnsetFallbackAction,
    effectiveAutoEnqueueOnUpload,
    effectiveClassificationFloor,
  });
  const policyFingerprint = crypto
    .createHash('sha256')
    .update(fingerprintInput, 'utf8')
    .digest('hex');

  return {
    folderId: input.folderId,
    folderPath: `/${folderNames.join('/')}`,
    hasAnyPolicy,
    hasOwnPolicy,
    effectiveAiMode,
    aiModeSourceFolderId,
    effectiveAllowedRouteIds,
    allowedRoutesSourceFolderId,
    effectiveClassificationRequirement,
    classificationRequirementSourceFolderId,
    effectiveUnsetFallbackAction,
    unsetFallbackSourceFolderId,
    effectiveAutoEnqueueOnUpload,
    effectiveClassificationFloor,
    floorSourceFolderId,
    policyVersion,
    policyFingerprint,
  };
}

/**
 * Evaluates upload classification requirements and computes the effective label,
 * decision rationale, and whether async AI classification should be enqueued.
 * Strictly separates classification determination from AI inference eligibility.
 */
export function evaluateUploadClassificationPolicy(input: {
  effectivePolicy: EffectiveFolderAiPolicy;
  existingFileClassification: ClassificationLabel | null;
  requestedClassification: ClassificationLabel | null;
}): UploadClassificationEvaluation {
  const { effectivePolicy, existingFileClassification, requestedClassification } = input;
  const isNewVersion = existingFileClassification !== null;

  // Preserve H-7 contract: new_version uploads may never change/weaken existing classification.
  if (
    isNewVersion &&
    requestedClassification !== null &&
    requestedClassification !== existingFileClassification
  ) {
    return {
      ok: false,
      status: 400,
      code: 'CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION',
      message: 'Classification cannot be changed via new_version upload',
      decisionReason: 'version_classification_change_rejected',
      policyVersion: effectivePolicy.policyVersion,
    };
  }

  const effectiveClassification = pickStricterClassification(
    pickStricterClassification(
      effectivePolicy.effectiveClassificationFloor,
      existingFileClassification ?? 'unset'
    ),
    requestedClassification ?? 'unset'
  );

  // Check mandatory classification BEFORE creating upload sessions or transferring bytes.
  if (effectivePolicy.effectiveClassificationRequirement === 'explicit_required') {
    if (
      !isNewVersion &&
      (requestedClassification === null || requestedClassification === 'unset')
    ) {
      return {
        ok: false,
        status: 422,
        code: 'CLASSIFICATION_REQUIRED',
        message: 'Explicit classification label is required for this destination folder',
        decisionReason: 'explicit_classification_required',
        policyVersion: effectivePolicy.policyVersion,
      };
    }
    if (isNewVersion && effectiveClassification === 'unset') {
      return {
        ok: false,
        status: 422,
        code: 'CLASSIFICATION_REQUIRED',
        message: 'Target file is unclassified and explicit classification is required',
        decisionReason: 'explicit_classification_required',
        policyVersion: effectivePolicy.policyVersion,
      };
    }
  } else if (
    effectivePolicy.effectiveClassificationRequirement === 'inherit_or_explicit' &&
    effectiveClassification === 'unset' &&
    effectivePolicy.effectiveUnsetFallbackAction === 'reject'
  ) {
    return {
      ok: false,
      status: 422,
      code: 'CLASSIFICATION_REQUIRED',
      message: 'Classification could not be inherited; please specify an explicit label',
      decisionReason: 'inherited_classification_missing_rejected',
      policyVersion: effectivePolicy.policyVersion,
    };
  }

  // Already-classified files NEVER enqueue AI inference or trigger model calls.
  const shouldEnqueueAi =
    effectiveClassification === 'unset' &&
    effectivePolicy.effectiveAiMode !== 'disabled' &&
    effectivePolicy.effectiveAutoEnqueueOnUpload;

  let classificationStatus: UploadClassificationStatus;
  if (effectiveClassification !== 'unset') {
    classificationStatus = 'classified';
  } else if (shouldEnqueueAi) {
    classificationStatus = 'queued_for_ai';
  } else if (effectivePolicy.effectiveClassificationRequirement === 'inherit_or_explicit') {
    classificationStatus = 'manual_review_required';
  } else {
    classificationStatus = 'unclassified';
  }

  let adjusted = false;
  let reason = 'explicit_accepted';
  let sourceFolderId: string | null = null;

  if (requestedClassification !== null && effectiveClassification !== requestedClassification) {
    adjusted = true;
    if (isNewVersion && effectiveClassification === existingFileClassification) {
      reason = 'preserved_existing_version_classification';
    } else {
      reason = 'elevated_by_ancestor_floor';
      sourceFolderId = effectivePolicy.floorSourceFolderId;
    }
  } else if (requestedClassification === null && effectiveClassification !== 'unset') {
    adjusted = true;
    if (isNewVersion && existingFileClassification !== 'unset') {
      if (effectiveClassification !== existingFileClassification) {
        reason = 'elevated_by_ancestor_floor';
        sourceFolderId = effectivePolicy.floorSourceFolderId;
      } else {
        reason = 'inherited_from_existing_version';
      }
    } else {
      reason = 'inherited_from_ancestor';
      sourceFolderId = effectivePolicy.floorSourceFolderId;
    }
  } else if (effectiveClassification === 'unset') {
    adjusted = false;
    if (shouldEnqueueAi) {
      reason = 'unset_queued_for_ai';
      sourceFolderId = effectivePolicy.aiModeSourceFolderId;
    } else if (effectivePolicy.effectiveClassificationRequirement === 'inherit_or_explicit') {
      reason = 'unset_manual_review_required';
      sourceFolderId = effectivePolicy.unsetFallbackSourceFolderId;
    } else {
      reason = 'unset_optional_ai_disabled';
    }
  }

  return {
    ok: true,
    effectiveClassification,
    classificationStatus,
    shouldEnqueueAi,
    decision: {
      requestedClassification,
      effectiveClassification,
      adjusted,
      reason,
      sourceFolderId,
      policyVersion: effectivePolicy.policyVersion,
      classificationRequirement: effectivePolicy.effectiveClassificationRequirement,
    },
  };
}
