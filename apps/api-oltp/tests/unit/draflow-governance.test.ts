import { describe, expect, it } from 'vitest';
import { HOST_COMMAND_NODE_TYPE } from '@draflow/host-command';
import { APPROVAL_NODE_TYPE } from '@draflow/human-task';
import { RULE_SCHEMA, SEMANTICS_STRICT_1 } from '@draflow/rules';
import {
  assertGovernanceWorkflowAllowed,
  buildGovernanceWorkflowDefinition,
  canonicalJsonStringify,
  computeApprovalReceiptDigest,
  createGovernanceNodeRegistry,
  runDraflowStep,
  toResolvedRuleDefinition,
  validateAndFreezeRuleDefinition,
  validateGovernanceActionPayload,
} from '../../src/domain/draflow-governance.js';
import { normalizeHttpRoute } from '../../src/observability/telemetry-sanitizer.js';
import { OltpDomainError } from '../../src/repositories/folder-repository.js';

function sampleRule(id = 'rule-share-check', revision = 1) {
  return {
    schema: RULE_SCHEMA,
    schemaVersion: 1,
    id,
    revision,
    semanticsVersion: SEMANTICS_STRICT_1,
    title: 'Require approval for external share or high DLP severity',
    inputSchema: {
      id: 'in-gov',
      revision: 1,
      fields: {
        classification: { type: 'string', required: true, nullable: false },
        dlpMatchCount: { type: 'number', required: false, nullable: true, integer: true },
      },
    },
    when: {
      any: [
        { field: 'classification', op: 'eq', value: 'confidential' },
        { field: 'dlpMatchCount', op: 'gte', value: 1 },
      ],
    },
  };
}

describe('Draflow governance domain helpers & strict node policies', () => {
  it('validates and freezes strict/1 rule definitions and rejects invalid rules', () => {
    const valid = validateAndFreezeRuleDefinition(sampleRule());
    expect(valid.definition.id).toBe('rule-share-check');
    expect(valid.contentDigest).toMatch(/^[0-9a-f]{64}$/);

    // Invalid semantics / unknown operator
    expect(() =>
      validateAndFreezeRuleDefinition({
        ...sampleRule('bad-rule', 1),
        semanticsVersion: 'loose/9',
      })
    ).toThrow(OltpDomainError);

    // Nested JSON-looking strings stay verbatim during canonical hashing
    const a = canonicalJsonStringify({ b: '[1, 2]', a: 1 });
    const b = canonicalJsonStringify({ a: 1, b: '[1,2]' });
    expect(a).not.toBe(b);
  });

  it('rejects pinData on governance workflows and forbids non-allowlisted nodes', async () => {
    const frozen = validateAndFreezeRuleDefinition(sampleRule());
    const { workflow } = buildGovernanceWorkflowDefinition({
      definitionId: 'wf-gov-share',
      revision: 1,
      name: 'Share Approval Workflow',
      pinnedRuleId: frozen.definition.id,
      pinnedRuleRevision: frozen.definition.revision,
      pinnedRuleContentDigest: frozen.contentDigest,
      approvalPolicyId: 'pol-sec-admin',
      approvalPolicyRevision: 1,
      autoCommitWhenUnmatched: false,
    });

    const registry = createGovernanceNodeRegistry(() =>
      toResolvedRuleDefinition(frozen.definition, frozen.contentDigest)
    );
    expect(() => assertGovernanceWorkflowAllowed(workflow, registry)).not.toThrow();

    // pinData on workflow definition is forbidden
    expect(() =>
      assertGovernanceWorkflowAllowed(
        {
          ...workflow,
          pinData: { approval: [{ json: { ok: true } }] },
        },
        registry
      )
    ).toThrow(OltpDomainError);

    // Runtime pinData targeting approval/hostCommand is refused by @draflow/core pinnable: false
    await expect(
      runDraflowStep({
        runId: 'run-pin-approval',
        workflow,
        resolveRule: () => toResolvedRuleDefinition(frozen.definition, frozen.contentDigest),
        triggerPayload: { operationId: 'op-1', classification: 'confidential' },
        pinData: {
          approval: [{ json: { fake: true } }],
        },
      })
    ).rejects.toThrow();

    await expect(
      runDraflowStep({
        runId: 'run-pin-cmd',
        workflow,
        resolveRule: () => toResolvedRuleDefinition(frozen.definition, frozen.contentDigest),
        triggerPayload: { operationId: 'op-2', classification: 'confidential' },
        pinData: {
          commit_cmd: [{ json: { fake: true } }],
        },
      })
    ).rejects.toThrow();

    // Disallowed node type (e.g. HTTP request) is blocked
    expect(() =>
      assertGovernanceWorkflowAllowed(
        {
          ...workflow,
          nodes: [
            ...workflow.nodes,
            {
              id: 'evil',
              type: 'draflow.httpRequest',
              typeVersion: 1,
              name: 'HTTP',
              position: { x: 0, y: 0 },
              parameters: {},
            },
          ],
        },
        registry
      )
    ).toThrow(OltpDomainError);

    // Ensure node type constants match real Draflow packages
    expect(workflow.nodes.some((n) => n.type === APPROVAL_NODE_TYPE)).toBe(true);
    expect(workflow.nodes.some((n) => n.type === HOST_COMMAND_NODE_TYPE)).toBe(true);
  });

  it('produces deterministic receipt digests sensitive to every bound field', () => {
    const base = {
      tenantId: 'tenant-1',
      operationId: 'op-1',
      approvalStepId: 'governance_approval',
      occurrence: 1,
      definitionId: 'wf-1',
      definitionRevision: 1,
      targetType: 'file' as const,
      targetId: 'file-1',
      targetVersion: '2',
      purpose: 'share_allow' as const,
      decidedBy: 'sec-admin-1',
      status: 'approved' as const,
      decisionReason: null,
    };

    const digest1 = computeApprovalReceiptDigest(base);
    const digest2 = computeApprovalReceiptDigest({ ...base });
    expect(digest1).toBe(digest2);

    // Changing any bound field changes the digest
    expect(computeApprovalReceiptDigest({ ...base, targetVersion: '3' })).not.toBe(digest1);
    expect(computeApprovalReceiptDigest({ ...base, definitionRevision: 2 })).not.toBe(digest1);
    expect(computeApprovalReceiptDigest({ ...base, decidedBy: 'other-admin' })).not.toBe(digest1);
    expect(computeApprovalReceiptDigest({ ...base, purpose: 'move' })).not.toBe(digest1);
  });

  it('validates closed actionPayload DTOs and normalizes governance HTTP route templates', () => {
    expect(validateGovernanceActionPayload('move', { targetFolderId: 'f-1' })).toEqual({
      targetFolderId: 'f-1',
    });
    expect(() =>
      validateGovernanceActionPayload('move', { targetFolderId: 'f-1', extra: true })
    ).toThrow(OltpDomainError);
    expect(() => validateGovernanceActionPayload('tag', { tags: ['bad tag with spaces'] })).toThrow(
      OltpDomainError
    );
    expect(
      validateGovernanceActionPayload('share_allow', { scope: 'external_partner', expiresInHours: 48 })
    ).toEqual({ scope: 'external_partner', expiresInHours: 48 });

    expect(normalizeHttpRoute('POST', '/v1/oltp/governance/rules')).toBe(
      '/v1/oltp/governance/rules'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/governance/workflows')).toBe(
      '/v1/oltp/governance/workflows'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/governance/events')).toBe(
      '/v1/oltp/governance/events'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/governance/operations/op-123')).toBe(
      '/v1/oltp/governance/operations/:operationId'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/governance/operations/op-123/cancel')).toBe(
      '/v1/oltp/governance/operations/:operationId/cancel'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/governance/approvals')).toBe(
      '/v1/oltp/governance/approvals'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/governance/approvals/req-1/decide')).toBe(
      '/v1/oltp/governance/approvals/:requestId/decide'
    );
  });
});
