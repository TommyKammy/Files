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
  MAX_GOVERNANCE_RULE_BYTES,
  MAX_GOVERNANCE_WORKFLOW_NODES,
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

  it('rejects unsupported custom workflow topologies that the approval handler cannot resume', () => {
    const frozen = validateAndFreezeRuleDefinition(sampleRule());
    const registry = createGovernanceNodeRegistry(() =>
      toResolvedRuleDefinition(frozen.definition, frozen.contentDigest)
    );
    const { workflow: validWorkflow } = buildGovernanceWorkflowDefinition({
      definitionId: 'wf-valid',
      revision: 1,
      name: 'Valid Workflow',
      pinnedRuleId: frozen.definition.id,
      pinnedRuleRevision: frozen.definition.revision,
      pinnedRuleContentDigest: frozen.contentDigest,
      approvalPolicyId: 'pol-1',
      approvalPolicyRevision: 1,
      autoCommitWhenUnmatched: false,
    });

    const expectedPin = {
      ruleId: frozen.definition.id,
      revision: frozen.definition.revision,
      contentDigest: frozen.contentDigest,
    };
    expect(() =>
      assertGovernanceWorkflowAllowed(validWorkflow, registry, expectedPin)
    ).not.toThrow();

    // Valid autoCommitWhenUnmatched: true (rule_eval[0] -> approval, rule_eval[1] -> commit_cmd)
    const { workflow: autoCommitWf } = buildGovernanceWorkflowDefinition({
      definitionId: 'wf-auto-valid',
      revision: 1,
      name: 'Valid Auto-Commit Workflow',
      pinnedRuleId: frozen.definition.id,
      pinnedRuleRevision: frozen.definition.revision,
      pinnedRuleContentDigest: frozen.contentDigest,
      approvalPolicyId: 'pol-1',
      approvalPolicyRevision: 1,
      autoCommitWhenUnmatched: true,
    });
    expect(() =>
      assertGovernanceWorkflowAllowed(autoCommitWf, registry, expectedPin)
    ).not.toThrow();

    // 1. Sequential two draflow.approval nodes
    const twoApprovals = {
      ...validWorkflow,
      nodes: [
        ...validWorkflow.nodes,
        {
          id: 'approval_2',
          type: APPROVAL_NODE_TYPE,
          typeVersion: 1,
          name: 'Second Approval',
          position: { x: 600, y: -80 },
          parameters: {
            operationId: '={{ $json.operationId }}',
            approvalStepId: 'second_approval',
            policyId: 'pol-2',
            policyRevision: 1,
            occurrence: 1,
          },
        },
      ],
      connections: [
        ...validWorkflow.connections.filter((c) => c.id !== 'c_approval_approved_commit'),
        {
          id: 'c_a1_a2',
          from: { node: 'approval', port: 'main', index: 0 },
          to: { node: 'approval_2', port: 'main', index: 0 },
        },
        {
          id: 'c_a2_cmd',
          from: { node: 'approval_2', port: 'main', index: 0 },
          to: { node: 'commit_cmd', port: 'main', index: 0 },
        },
      ],
    };
    expect(() => assertGovernanceWorkflowAllowed(twoApprovals, registry, expectedPin)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 })
    );

    // 2. Approved output (index 0) wired to terminal noOp instead of hostCommand
    const approvedToNoOp = {
      ...validWorkflow,
      connections: validWorkflow.connections.map((c) =>
        c.id === 'c_approval_approved_commit'
          ? { ...c, to: { node: 'done', port: 'main', index: 0 } }
          : c
      ),
    };
    expect(() => assertGovernanceWorkflowAllowed(approvedToNoOp, registry, expectedPin)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 })
    );

    // 3. Rejected output (index 1) wired to hostCommand
    const rejectedToCommit = {
      ...validWorkflow,
      connections: validWorkflow.connections.map((c) =>
        c.id === 'c_approval_rejected_done'
          ? { ...c, to: { node: 'commit_cmd', port: 'main', index: 0 } }
          : c
      ),
    };
    expect(() => assertGovernanceWorkflowAllowed(rejectedToCommit, registry, expectedPin)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 })
    );

    // 4. hostCommand wired back to approval (unsupported post-commit approval)
    const cmdToApproval = {
      ...validWorkflow,
      connections: validWorkflow.connections.map((c) =>
        c.id === 'c_commit_succeeded_done'
          ? { ...c, to: { node: 'approval', port: 'main', index: 0 } }
          : c
      ),
    };
    expect(() => assertGovernanceWorkflowAllowed(cmdToApproval, registry, expectedPin)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 })
    );

    // 5. ruleEvaluate referencing wrong pinned rule revision
    expect(() =>
      assertGovernanceWorkflowAllowed(validWorkflow, registry, {
        ruleId: frozen.definition.id,
        revision: 99,
      })
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 }));

    // 6. ruleEvaluate unmatched branch fanning out in parallel to both approval and hostCommand
    const parallelFanout = {
      ...validWorkflow,
      connections: [
        ...validWorkflow.connections,
        {
          id: 'c_rule_unmatched_parallel_cmd',
          from: { node: 'rule_eval', port: 'main', index: 1 },
          to: { node: 'commit_cmd', port: 'main', index: 0 },
        },
        {
          id: 'c_rule_unmatched_parallel_approval',
          from: { node: 'rule_eval', port: 'main', index: 1 },
          to: { node: 'approval', port: 'main', index: 0 },
        },
      ],
    };
    expect(() => assertGovernanceWorkflowAllowed(parallelFanout, registry, expectedPin)).toThrow(
      expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 })
    );

    // 7. Hardcoded literal operationId on approval node
    const literalApprovalOpId = {
      ...validWorkflow,
      nodes: validWorkflow.nodes.map((n) =>
        n.type === APPROVAL_NODE_TYPE
          ? { ...n, parameters: { ...n.parameters, operationId: 'literal-op-id' } }
          : n
      ),
    };
    expect(() =>
      assertGovernanceWorkflowAllowed(literalApprovalOpId, registry, expectedPin)
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 }));

    // 8. Hardcoded literal operationId on hostCommand node
    const literalCommandOpId = {
      ...validWorkflow,
      nodes: validWorkflow.nodes.map((n) =>
        n.type === HOST_COMMAND_NODE_TYPE
          ? { ...n, parameters: { ...n.parameters, operationId: 'literal-cmd-op-id' } }
          : n
      ),
    };
    expect(() =>
      assertGovernanceWorkflowAllowed(literalCommandOpId, registry, expectedPin)
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 }));
  });

  it('extracts ruleEvidence for custom ruleEvaluate node IDs and enforces rule/workflow size and graph bounds', async () => {
    const frozen = validateAndFreezeRuleDefinition(sampleRule());
    const registry = createGovernanceNodeRegistry(() =>
      toResolvedRuleDefinition(frozen.definition, frozen.contentDigest)
    );
    const { workflow: validWorkflow } = buildGovernanceWorkflowDefinition({
      definitionId: 'wf-custom-rule-id',
      revision: 1,
      name: 'Custom Rule Node ID Workflow',
      pinnedRuleId: frozen.definition.id,
      pinnedRuleRevision: frozen.definition.revision,
      pinnedRuleContentDigest: frozen.contentDigest,
      approvalPolicyId: 'pol-1',
      approvalPolicyRevision: 1,
      autoCommitWhenUnmatched: false,
    });

    // L-1: Rename 'rule_eval' -> 'custom_rule_node' and verify ruleEvidence is still extracted
    const renamedWorkflow = {
      ...validWorkflow,
      nodes: validWorkflow.nodes.map((n) =>
        n.id === 'rule_eval' ? { ...n, id: 'custom_rule_node' } : n
      ),
      connections: validWorkflow.connections.map((c) => ({
        ...c,
        from: c.from.node === 'rule_eval' ? { ...c.from, node: 'custom_rule_node' } : c.from,
        to: c.to.node === 'rule_eval' ? { ...c.to, node: 'custom_rule_node' } : c.to,
      })),
    };
    const step = await runDraflowStep({
      runId: 'run-renamed-rule',
      workflow: renamedWorkflow,
      resolveRule: () => toResolvedRuleDefinition(frozen.definition, frozen.contentDigest),
      triggerPayload: { operationId: 'op-custom-1', classification: 'confidential' },
    });
    expect(step.ruleEvidence).not.toBeNull();
    expect(step.ruleEvidence?.matched).toBe(true);
    expect(step.ruleEvidence?.ruleId).toBe(frozen.definition.id);

    // L-2: Oversized workflow node count rejected with 422 UNSUPPORTED_WORKFLOW_TOPOLOGY
    const extraNoOps = Array.from(
      { length: MAX_GOVERNANCE_WORKFLOW_NODES - validWorkflow.nodes.length + 1 },
      (_, idx) => ({
        id: `noop_${idx}`,
        type: 'draflow.noOp',
        typeVersion: 1,
        name: `Extra NoOp ${idx}`,
        position: { x: 1000 + idx * 10, y: 0 },
        parameters: {},
      })
    );
    expect(() =>
      assertGovernanceWorkflowAllowed(
        {
          ...validWorkflow,
          nodes: [...validWorkflow.nodes, ...extraNoOps],
        },
        registry
      )
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_WORKFLOW_TOPOLOGY', status: 422 }));

    // L-2: Oversized rule payload rejected with 413 PAYLOAD_TOO_LARGE
    expect(() =>
      validateAndFreezeRuleDefinition({
        ...sampleRule('big-rule', 1),
        title: 'x'.repeat(MAX_GOVERNANCE_RULE_BYTES + 100),
      })
    ).toThrow(expect.objectContaining({ code: 'PAYLOAD_TOO_LARGE', status: 413 }));
  });
});
