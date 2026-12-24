import { describe, expect, it } from 'vitest';
import {
  createAiModelRuntime,
  type AiModelRoute,
  type TenantAiPolicy,
} from '../../src/domain/ai-egress-guard.js';
import {
  composeEffectiveFolderAiPolicy,
  evaluateUploadClassificationPolicy,
  normalizeAllowedRouteIds,
} from '../../src/domain/folder-ai-policy.js';

const BASE_TENANT_POLICY: TenantAiPolicy = {
  mode: 'content_excerpt',
  allowInternalExternalCloud: true,
  allowPublicExternalCloud: true,
  autoApplyThreshold: null,
  approvedExternalRegions: ['ap-northeast-1'],
  maxConcurrentRequests: 4,
  dailyRequestBudget: 100,
};

const ROUTE_LOCAL: AiModelRoute = {
  id: 'local-ollama',
  zone: 'local_closed',
  baseUrl: 'http://127.0.0.1:11434/v1',
  model: 'qwen2.5:14b',
};

const ROUTE_EXT_A: AiModelRoute = {
  id: 'ext-approved',
  zone: 'external_cloud',
  baseUrl: 'https://llm-a.example.com/v1',
  model: 'model-a',
  region: 'ap-northeast-1',
  contractId: 'zdr-a',
  zeroDataRetention: true,
};

const ROUTE_EXT_B: AiModelRoute = {
  id: 'ext-other',
  zone: 'external_cloud',
  baseUrl: 'https://llm-b.example.com/v1',
  model: 'model-b',
  region: 'ap-northeast-1',
  contractId: 'zdr-b',
  zeroDataRetention: true,
};

describe('Issue #3: folder-ai-policy pure composition & evaluation', () => {
  it('preserves backward compatibility when no folder_ai_policies exist', () => {
    const effective = composeEffectiveFolderAiPolicy({
      folderId: 'f-leaf',
      tenantPolicy: { mode: 'content_excerpt' },
      ancestorChain: [
        {
          folderId: 'f-root',
          folderName: 'Root',
          folderClassification: 'unset',
          deletedAt: null,
          policy: null,
        },
        {
          folderId: 'f-leaf',
          folderName: 'Leaf',
          folderClassification: 'unset',
          deletedAt: null,
          policy: null,
        },
      ],
    });
    expect(effective.hasAnyPolicy).toBe(false);
    expect(effective.effectiveClassificationRequirement).toBe('optional');
    expect(effective.effectiveUnsetFallbackAction).toBe('manual_review');
    expect(effective.effectiveAutoEnqueueOnUpload).toBe(false);
    expect(effective.effectiveAiMode).toBe('content_excerpt');
    expect(effective.effectiveAllowedRouteIds).toBeNull();
    expect(effective.policyVersion).toBe('0');

    const evalRes = evaluateUploadClassificationPolicy({
      effectivePolicy: effective,
      existingFileClassification: null,
      requestedClassification: null,
    });
    expect(evalRes.ok).toBe(true);
    if (evalRes.ok) {
      expect(evalRes.shouldEnqueueAi).toBe(false);
      expect(evalRes.effectiveClassification).toBe('unset');
      expect(evalRes.classificationStatus).toBe('unclassified');
    }
  });

  it('only tightens AI mode, allowed routes (intersection), requirement, and classification floor down the hierarchy', () => {
    const effective = composeEffectiveFolderAiPolicy({
      folderId: 'f-child',
      tenantPolicy: { mode: 'metadata_only' },
      ancestorChain: [
        {
          folderId: 'f-parent',
          folderName: 'Finance',
          folderClassification: 'internal',
          deletedAt: null,
          policy: {
            folderId: 'f-parent',
            policyVersion: '2',
            classificationRequirement: 'inherit_or_explicit',
            unsetFallbackAction: 'reject',
            aiMode: 'metadata_only',
            allowedRouteIds: ['ext-approved', 'ext-other'],
            autoEnqueueOnUpload: true,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
        {
          folderId: 'f-child',
          folderName: 'Reports',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-child',
            policyVersion: '3',
            classificationRequirement: 'explicit_required',
            unsetFallbackAction: 'manual_review', // cannot relax parent 'reject'
            aiMode: 'content_excerpt', // cannot relax tenant/parent 'metadata_only'
            allowedRouteIds: ['ext-approved', 'unlisted-route'], // intersected -> ['ext-approved']
            autoEnqueueOnUpload: true,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
      ],
    });
    expect(effective.effectiveAiMode).toBe('metadata_only');
    expect(effective.effectiveAllowedRouteIds).toEqual(['ext-approved']);
    expect(effective.allowedRoutesSourceFolderId).toBe('f-child');
    expect(effective.effectiveClassificationRequirement).toBe('explicit_required');
    expect(effective.effectiveUnsetFallbackAction).toBe('reject');
    expect(effective.effectiveClassificationFloor).toBe('internal');
    expect(effective.floorSourceFolderId).toBe('f-parent');
    expect(effective.policyVersion).toBe('5');
  });

  it('fails closed when route intersection is empty', () => {
    const effective = composeEffectiveFolderAiPolicy({
      folderId: 'f-child',
      tenantPolicy: { mode: 'metadata_only' },
      ancestorChain: [
        {
          folderId: 'f-parent',
          folderName: 'P',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-parent',
            policyVersion: '1',
            classificationRequirement: 'optional',
            unsetFallbackAction: 'manual_review',
            aiMode: 'metadata_only',
            allowedRouteIds: ['ext-approved'],
            autoEnqueueOnUpload: true,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
        {
          folderId: 'f-child',
          folderName: 'C',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-child',
            policyVersion: '1',
            classificationRequirement: 'optional',
            unsetFallbackAction: 'manual_review',
            aiMode: 'metadata_only',
            allowedRouteIds: ['ext-other'],
            autoEnqueueOnUpload: true,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
      ],
    });
    expect(effective.effectiveAllowedRouteIds).toEqual([]);
  });

  it('evaluates explicit_required, inherit_or_explicit, elevation reason, and version downgrade rejection', () => {
    const explicitPolicy = composeEffectiveFolderAiPolicy({
      folderId: 'f-exp',
      tenantPolicy: { mode: 'disabled' },
      ancestorChain: [
        {
          folderId: 'f-exp',
          folderName: 'Approved',
          folderClassification: 'confidential',
          deletedAt: null,
          policy: {
            folderId: 'f-exp',
            policyVersion: '1',
            classificationRequirement: 'explicit_required',
            unsetFallbackAction: 'reject',
            aiMode: 'disabled',
            allowedRouteIds: [],
            autoEnqueueOnUpload: false,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
      ],
    });

    // Missing requested classification rejected even though ancestor has floor.
    const missing = evaluateUploadClassificationPolicy({
      effectivePolicy: explicitPolicy,
      existingFileClassification: null,
      requestedClassification: null,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.status).toBe(422);
      expect(missing.code).toBe('CLASSIFICATION_REQUIRED');
    }

    // Requested 'public' elevated to 'confidential' with reason and zero AI enqueue.
    const elevated = evaluateUploadClassificationPolicy({
      effectivePolicy: explicitPolicy,
      existingFileClassification: null,
      requestedClassification: 'public',
    });
    expect(elevated.ok).toBe(true);
    if (elevated.ok) {
      expect(elevated.effectiveClassification).toBe('confidential');
      expect(elevated.shouldEnqueueAi).toBe(false);
      expect(elevated.decision.adjusted).toBe(true);
      expect(elevated.decision.reason).toBe('elevated_by_ancestor_floor');
      expect(elevated.decision.sourceFolderId).toBe('f-exp');
    }

    // Existing version cannot be downgraded.
    const downgrade = evaluateUploadClassificationPolicy({
      effectivePolicy: explicitPolicy,
      existingFileClassification: 'confidential',
      requestedClassification: 'internal',
    });
    expect(downgrade.ok).toBe(false);
    if (!downgrade.ok) {
      expect(downgrade.status).toBe(400);
      expect(downgrade.code).toBe('CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION');
    }
  });

  it('normalizes allowedRouteIds strictly', () => {
    expect(normalizeAllowedRouteIds(null)).toEqual({ ok: true, value: null });
    expect(normalizeAllowedRouteIds([' b ', 'a', 'a'])).toEqual({ ok: true, value: ['a', 'b'] });
    expect(normalizeAllowedRouteIds(['bad\nid']).ok).toBe(false);
    expect(normalizeAllowedRouteIds('ext-approved').ok).toBe(false);
  });

  it('enforces allowedRouteIds strictly in AiModelRuntime with zero fallback to unpermitted routes on timeout', async () => {
    const calledUrls: string[] = [];
    const runtime = createAiModelRuntime(
      {
        routes: [ROUTE_LOCAL, ROUTE_EXT_A, ROUTE_EXT_B],
        fallbackOrder: {
          'ext-approved': ['ext-other'],
        },
      },
      (async (url: string | URL) => {
        const s = String(url);
        calledUrls.push(s);
        if (s.startsWith(ROUTE_EXT_A.baseUrl)) {
          throw new Error('simulated timeout');
        }
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    suggestedLabel: 'internal',
                    confidence: 0.9,
                    reason: 'fallback',
                  }),
                },
              },
            ],
          }),
          { status: 200 }
        );
      }) as typeof fetch
    );

    const plan = runtime.planForScope('internal_cloud_allowed', BASE_TENANT_POLICY, undefined, {
      allowedRouteIds: ['ext-approved'],
    });
    expect(plan.allowedRoutes.map((r) => r.id)).toEqual(['ext-approved']);

    await expect(
      runtime.classify({
        tenantId: 't-1',
        dataScope: 'internal_cloud_allowed',
        tenantPolicy: BASE_TENANT_POLICY,
        context: {
          fileName: 'doc.txt',
          extension: 'txt',
          mimeType: 'text/plain',
          sizeBytes: 10,
          folderPath: '/Reports',
          uploaderEmail: 'u@example.com',
          excerpt: null,
        },
        allowedRouteIds: ['ext-approved'],
      })
    ).rejects.toThrow();

    expect(calledUrls).toEqual([`${ROUTE_EXT_A.baseUrl}/chat/completions`]);
  });

  it('Plan A regressions (M-1, M-6, L-3): optional child never overrides parent manual_review, tenantPolicy changes fingerprint, and planForScope guards disabled/unknown/local', () => {
    // M-1: optional child policy with default 'reject' must NOT override parent inherit_or_explicit + manual_review
    const composed = composeEffectiveFolderAiPolicy({
      folderId: 'f-child',
      tenantPolicy: {
        mode: 'content_excerpt',
        allowInternalExternalCloud: true,
        allowPublicExternalCloud: true,
        approvedExternalRegions: ['ap-northeast-1'],
        autoApplyThreshold: null,
      },
      ancestorChain: [
        {
          folderId: 'f-parent',
          folderName: 'Parent',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-parent',
            policyVersion: '1',
            classificationRequirement: 'inherit_or_explicit',
            unsetFallbackAction: 'manual_review',
            aiMode: 'metadata_only',
            allowedRouteIds: null,
            autoEnqueueOnUpload: false,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
        {
          folderId: 'f-child',
          folderName: 'Child',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-child',
            policyVersion: '1',
            classificationRequirement: 'optional',
            unsetFallbackAction: 'reject',
            aiMode: 'disabled',
            allowedRouteIds: null,
            autoEnqueueOnUpload: false,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
      ],
    });
    expect(composed.effectiveClassificationRequirement).toBe('inherit_or_explicit');
    expect(composed.effectiveUnsetFallbackAction).toBe('manual_review');

    // M-6: changing tenant external cloud allow flag changes policyFingerprint
    const composedTight = composeEffectiveFolderAiPolicy({
      folderId: 'f-child',
      tenantPolicy: {
        mode: 'content_excerpt',
        allowInternalExternalCloud: false,
        allowPublicExternalCloud: true,
        approvedExternalRegions: ['ap-northeast-1'],
        autoApplyThreshold: null,
      },
      ancestorChain: [
        {
          folderId: 'f-parent',
          folderName: 'Parent',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-parent',
            policyVersion: '1',
            classificationRequirement: 'inherit_or_explicit',
            unsetFallbackAction: 'manual_review',
            aiMode: 'metadata_only',
            allowedRouteIds: null,
            autoEnqueueOnUpload: false,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
        {
          folderId: 'f-child',
          folderName: 'Child',
          folderClassification: 'unset',
          deletedAt: null,
          policy: {
            folderId: 'f-child',
            policyVersion: '1',
            classificationRequirement: 'optional',
            unsetFallbackAction: 'reject',
            aiMode: 'disabled',
            allowedRouteIds: null,
            autoEnqueueOnUpload: false,
            updatedBy: 'u-admin',
            updatedAt: '2026-12-25T00:00:00Z',
          },
        },
      ],
    });
    expect(composedTight.policyFingerprint).not.toBe(composed.policyFingerprint);

    // L-3: disabled mode, unknown preferredRouteId under allow-list, and disallowed local preferredRouteId
    const runtime = createAiModelRuntime({ routes: [ROUTE_LOCAL, ROUTE_EXT_A] });
    expect(
      runtime.planForScope('internal_cloud_allowed', { ...BASE_TENANT_POLICY, mode: 'disabled' })
        .blockedReason
    ).toBe('PROHIBITED_OR_DISABLED');
    expect(
      runtime.planForScope('internal_cloud_allowed', BASE_TENANT_POLICY, 'unregistered-route', {
        allowedRouteIds: ['ext-approved'],
      }).blockedReason
    ).toBe('NO_APPROVED_ROUTE');
    expect(
      runtime.planForScope('internal_cloud_allowed', BASE_TENANT_POLICY, 'local-ollama', {
        allowedRouteIds: ['ext-approved'],
      }).blockedReason
    ).toBe('NO_APPROVED_ROUTE');
  });
});
