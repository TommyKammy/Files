import crypto from 'node:crypto';
import {
  assertValidWorkflow,
  ExecutionEngine,
  NodeRegistry,
  type Checkpoint,
  type ExecutionPersistence,
  type JsonObject,
  type RunResult,
  type SuspensionRequest,
  type WaitResult,
  type Workflow,
} from '@draflow/core';
import {
  HOST_COMMAND_NODE_TYPE,
  HOST_COMMAND_WAIT_KIND,
  hostCommandNode,
  parseHostCommandWaitRequest,
  type HostCommandOutcome,
  type HostCommandWaitRequest,
} from '@draflow/host-command';
import {
  APPROVAL_NODE_TYPE,
  APPROVAL_WAIT_KIND,
  approvalNode,
  parseApprovalWaitRequest,
  type ApprovalDecision,
  type ApprovalWaitRequest,
} from '@draflow/human-task';
import { manualTriggerNode, noOpNode } from '@draflow/nodes';
import {
  RULE_EVALUATE_NODE_TYPE,
  createRuleEvaluateNode,
  type RuleReference,
  type RuleResolver,
} from '@draflow/rule-node';
import {
  validateRuleDefinition,
  type ResolvedRuleDefinition,
  type RuleDefinition,
} from '@draflow/rules';
import type {
  FileShareScope,
  GovernanceApprovalStatus,
  GovernancePurpose,
  GovernanceTriggerEvent,
} from '../db/types.js';
import { OltpDomainError } from '../repositories/folder-repository.js';

export const GOVERNANCE_APPROVAL_STEP_ID = 'governance_approval';
export const GOVERNANCE_COMMIT_COMMAND_TYPE = 'files.governance.commit';
export const GOVERNANCE_COMMIT_STEP_ID = 'commit_business_action';

export const MAX_GOVERNANCE_RULE_BYTES = 64 * 1024;
export const MAX_GOVERNANCE_WORKFLOW_BYTES = 128 * 1024;
export const MAX_GOVERNANCE_WORKFLOW_NODES = 32;
export const MAX_GOVERNANCE_WORKFLOW_CONNECTIONS = 64;

export const GOVERNANCE_ALLOWED_NODE_TYPES = new Set([
  manualTriggerNode.type,
  noOpNode.type,
  RULE_EVALUATE_NODE_TYPE,
  APPROVAL_NODE_TYPE,
  HOST_COMMAND_NODE_TYPE,
]);

const TRIGGER_EVENTS = new Set<GovernanceTriggerEvent>([
  'file.uploaded',
  'dlp.scan_completed',
  'file.classification_changed',
  'file.share_requested',
]);

const PURPOSES = new Set<GovernancePurpose>(['move', 'tag', 'share_allow', 'quarantine']);
const SHARE_SCOPES = new Set<FileShareScope>([
  'internal_link',
  'external_partner',
  'company_read',
]);

const TAG_RE = /^[a-zA-Z0-9_.:-]{1,48}$/;
const ID_RE = /^[a-zA-Z0-9_.:-]{1,128}$/;

export type GovernanceActionPayload =
  | { targetFolderId: string }
  | { tags: string[] }
  | { scope: FileShareScope; expiresInHours?: number }
  | { targetFolderId?: string; reasonCode?: string };

export type GovernanceEventFacts = Record<string, string | number | boolean | null>;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Deterministic JSON serialization that sorts object keys recursively without
 * altering or re-parsing nested string values.
 */
export function canonicalJsonStringify(value: unknown): string {
  const normalize = (v: unknown): unknown => {
    if (Array.isArray(v)) {
      return v.map((item) => normalize(item));
    }
    if (isPlainObject(v)) {
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(v).sort()) {
        const entry = v[key];
        if (entry !== undefined) {
          sorted[key] = normalize(entry);
        }
      }
      return sorted;
    }
    return v;
  };
  return JSON.stringify(normalize(value));
}

export function computeCanonicalDigest(value: unknown): string {
  return crypto
    .createHash('sha256')
    .update(canonicalJsonStringify(value))
    .digest('hex');
}

export interface ApprovalReceiptBindingInput {
  tenantId: string;
  operationId: string;
  approvalStepId: string;
  occurrence: number;
  definitionId: string;
  definitionRevision: number;
  targetType: 'file';
  targetId: string;
  targetVersion: string;
  purpose: GovernancePurpose;
  decidedBy: string;
  status: GovernanceApprovalStatus;
  decisionReason?: string | null;
}

export function computeApprovalReceiptDigest(input: ApprovalReceiptBindingInput): string {
  return computeCanonicalDigest({
    schema: 'files.governance.approval_receipt/v1',
    tenantId: input.tenantId,
    operationId: input.operationId,
    approvalStepId: input.approvalStepId,
    occurrence: input.occurrence,
    definitionId: input.definitionId,
    definitionRevision: input.definitionRevision,
    targetType: input.targetType,
    targetId: input.targetId,
    targetVersion: String(input.targetVersion),
    purpose: input.purpose,
    decidedBy: input.decidedBy,
    status: input.status,
    decisionReason: input.decisionReason ?? null,
  });
}

export function assertGovernanceTriggerEvent(raw: unknown): GovernanceTriggerEvent {
  if (typeof raw !== 'string' || !TRIGGER_EVENTS.has(raw as GovernanceTriggerEvent)) {
    throw new OltpDomainError(
      'INVALID_TRIGGER_EVENT',
      400,
      `triggerEvent must be one of: ${[...TRIGGER_EVENTS].join(', ')}`
    );
  }
  return raw as GovernanceTriggerEvent;
}

export function assertGovernancePurpose(raw: unknown): GovernancePurpose {
  if (typeof raw !== 'string' || !PURPOSES.has(raw as GovernancePurpose)) {
    throw new OltpDomainError(
      'INVALID_PURPOSE',
      400,
      `purpose must be one of: ${[...PURPOSES].join(', ')}`
    );
  }
  return raw as GovernancePurpose;
}

export function assertGovernanceId(raw: unknown, fieldName: string): string {
  if (typeof raw !== 'string' || !ID_RE.test(raw.trim())) {
    throw new OltpDomainError(
      'INVALID_REQUEST',
      400,
      `${fieldName} must match ${ID_RE.source}`
    );
  }
  return raw.trim();
}

export function validateGovernanceActionPayload(
  purpose: GovernancePurpose,
  raw: unknown
): GovernanceActionPayload {
  if (!isPlainObject(raw)) {
    throw new OltpDomainError('INVALID_ACTION_PAYLOAD', 400, 'actionPayload must be an object');
  }
  const keys = Object.keys(raw);
  switch (purpose) {
    case 'move': {
      if (keys.length !== 1 || keys[0] !== 'targetFolderId') {
        throw new OltpDomainError(
          'INVALID_ACTION_PAYLOAD',
          400,
          'move actionPayload must contain only targetFolderId'
        );
      }
      const targetFolderId = raw.targetFolderId;
      if (typeof targetFolderId !== 'string' || targetFolderId.trim().length === 0) {
        throw new OltpDomainError(
          'INVALID_ACTION_PAYLOAD',
          400,
          'targetFolderId must be a non-empty string'
        );
      }
      return { targetFolderId: targetFolderId.trim() };
    }
    case 'tag': {
      if (keys.length !== 1 || keys[0] !== 'tags' || !Array.isArray(raw.tags)) {
        throw new OltpDomainError(
          'INVALID_ACTION_PAYLOAD',
          400,
          'tag actionPayload must contain only tags array'
        );
      }
      if (raw.tags.length < 1 || raw.tags.length > 10) {
        throw new OltpDomainError(
          'INVALID_ACTION_PAYLOAD',
          400,
          'tags must contain between 1 and 10 entries'
        );
      }
      const dedup = new Set<string>();
      for (const entry of raw.tags) {
        if (typeof entry !== 'string' || !TAG_RE.test(entry.trim())) {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            'Each tag must match ^[a-zA-Z0-9_.:-]{1,48}$'
          );
        }
        const normalizedTag = entry.trim();
        if (normalizedTag.toLowerCase() === 'quarantined') {
          throw new OltpDomainError(
            'RESERVED_TAG',
            400,
            'Tag "quarantined" is reserved and must be applied via the quarantine action'
          );
        }
        dedup.add(normalizedTag);
      }
      return { tags: [...dedup] };
    }
    case 'share_allow': {
      for (const k of keys) {
        if (k !== 'scope' && k !== 'expiresInHours') {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            `Unexpected field in share_allow actionPayload: ${k}`
          );
        }
      }
      if (typeof raw.scope !== 'string' || !SHARE_SCOPES.has(raw.scope as FileShareScope)) {
        throw new OltpDomainError(
          'INVALID_ACTION_PAYLOAD',
          400,
          `scope must be one of: ${[...SHARE_SCOPES].join(', ')}`
        );
      }
      const out: { scope: FileShareScope; expiresInHours?: number } = {
        scope: raw.scope as FileShareScope,
      };
      if (raw.expiresInHours !== undefined) {
        if (
          typeof raw.expiresInHours !== 'number' ||
          !Number.isSafeInteger(raw.expiresInHours) ||
          raw.expiresInHours < 1 ||
          raw.expiresInHours > 8760
        ) {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            'expiresInHours must be an integer between 1 and 8760'
          );
        }
        out.expiresInHours = raw.expiresInHours;
      }
      return out;
    }
    case 'quarantine': {
      for (const k of keys) {
        if (k !== 'targetFolderId' && k !== 'reasonCode') {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            `Unexpected field in quarantine actionPayload: ${k}`
          );
        }
      }
      const out: { targetFolderId?: string; reasonCode?: string } = {};
      if (raw.targetFolderId !== undefined) {
        if (typeof raw.targetFolderId !== 'string' || raw.targetFolderId.trim().length === 0) {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            'targetFolderId must be a non-empty string'
          );
        }
        out.targetFolderId = raw.targetFolderId.trim();
      }
      if (raw.reasonCode !== undefined) {
        if (typeof raw.reasonCode !== 'string' || !ID_RE.test(raw.reasonCode.trim())) {
          throw new OltpDomainError(
            'INVALID_ACTION_PAYLOAD',
            400,
            'reasonCode must be a bounded identifier string'
          );
        }
        out.reasonCode = raw.reasonCode.trim();
      }
      return out;
    }
  }
}

export function validateGovernanceEventFacts(raw: unknown): GovernanceEventFacts {
  if (raw === undefined || raw === null) {
    return {};
  }
  if (!isPlainObject(raw)) {
    throw new OltpDomainError('INVALID_EVENT_FACTS', 400, 'eventFacts must be a plain object');
  }
  const entries = Object.entries(raw);
  if (entries.length > 32) {
    throw new OltpDomainError('INVALID_EVENT_FACTS', 400, 'eventFacts supports at most 32 keys');
  }
  const out: GovernanceEventFacts = {};
  for (const [key, value] of entries) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new OltpDomainError('INVALID_EVENT_FACTS', 400, 'Disallowed eventFacts key');
    }
    if (value === null || typeof value === 'boolean') {
      out[key] = value;
    } else if (typeof value === 'number') {
      if (!Number.isFinite(value)) {
        throw new OltpDomainError('INVALID_EVENT_FACTS', 400, `Non-finite number for ${key}`);
      }
      out[key] = value;
    } else if (typeof value === 'string') {
      if (value.length > 256) {
        throw new OltpDomainError('INVALID_EVENT_FACTS', 400, `eventFacts.${key} exceeds 256 chars`);
      }
      out[key] = value;
    } else {
      throw new OltpDomainError(
        'INVALID_EVENT_FACTS',
        400,
        `eventFacts.${key} must be a scalar value`
      );
    }
  }
  return out;
}

export function validateAndFreezeRuleDefinition(rawRule: unknown): {
  definition: RuleDefinition;
  contentDigest: string;
} {
  if (!isPlainObject(rawRule)) {
    throw new OltpDomainError(
      'INVALID_RULE_DEFINITION',
      422,
      'Rule definition must be a plain JSON object'
    );
  }
  if (Buffer.byteLength(JSON.stringify(rawRule), 'utf8') > MAX_GOVERNANCE_RULE_BYTES) {
    throw new OltpDomainError(
      'PAYLOAD_TOO_LARGE',
      413,
      `Rule definition exceeds maximum size (${MAX_GOVERNANCE_RULE_BYTES} bytes)`
    );
  }
  const candidate = rawRule as unknown as RuleDefinition;
  const contentDigest = computeCanonicalDigest(candidate);
  const checked = validateRuleDefinition(toResolvedRuleDefinition(candidate, contentDigest));
  if (!checked.ok) {
    const summary = checked.issues
      .slice(0, 5)
      .map((i) => `${i.code}@${i.path}: ${i.reason}`)
      .join('; ');
    throw new OltpDomainError(
      'INVALID_RULE_DEFINITION',
      422,
      `Invalid Draflow rule definition: ${summary}`
    );
  }
  return { definition: candidate, contentDigest };
}

export function toResolvedRuleDefinition(
  definition: RuleDefinition,
  contentDigest: string
): ResolvedRuleDefinition {
  return {
    definition,
    contentDigest,
    dependencies: [],
  };
}

export function createGovernanceNodeRegistry(ruleResolver: RuleResolver): NodeRegistry {
  const registry = new NodeRegistry();
  registry.register(manualTriggerNode);
  registry.register(noOpNode);
  registry.register(createRuleEvaluateNode({ resolve: ruleResolver }));
  registry.register(approvalNode);
  registry.register(hostCommandNode);
  return registry;
}

export interface ExpectedGovernanceRulePin {
  ruleId: string;
  revision: number;
  contentDigest?: string;
}

export function assertGovernanceWorkflowAllowed(
  workflow: Workflow,
  registry: NodeRegistry,
  expectedPin?: ExpectedGovernanceRulePin
): void {
  if (workflow.pinData && Object.keys(workflow.pinData).length > 0) {
    throw new OltpDomainError(
      'PIN_DATA_FORBIDDEN',
      422,
      'pinData is strictly forbidden in governance workflows'
    );
  }
  if (Buffer.byteLength(JSON.stringify(workflow), 'utf8') > MAX_GOVERNANCE_WORKFLOW_BYTES) {
    throw new OltpDomainError(
      'PAYLOAD_TOO_LARGE',
      413,
      `Governance workflow exceeds maximum size (${MAX_GOVERNANCE_WORKFLOW_BYTES} bytes)`
    );
  }
  if (workflow.nodes.length > MAX_GOVERNANCE_WORKFLOW_NODES) {
    throw new OltpDomainError(
      'UNSUPPORTED_WORKFLOW_TOPOLOGY',
      422,
      `Governance workflow supports at most ${MAX_GOVERNANCE_WORKFLOW_NODES} nodes`
    );
  }
  if (workflow.connections.length > MAX_GOVERNANCE_WORKFLOW_CONNECTIONS) {
    throw new OltpDomainError(
      'UNSUPPORTED_WORKFLOW_TOPOLOGY',
      422,
      `Governance workflow supports at most ${MAX_GOVERNANCE_WORKFLOW_CONNECTIONS} connections`
    );
  }
  for (const node of workflow.nodes) {
    if (!GOVERNANCE_ALLOWED_NODE_TYPES.has(node.type)) {
      throw new OltpDomainError(
        'DISALLOWED_WORKFLOW_NODE',
        422,
        `Node type "${node.type}" is not permitted in governance workflows`
      );
    }
  }
  assertValidWorkflow(workflow, registry);

  const nodeById = new Map<string, Workflow['nodes'][number]>();
  const triggerNodes: Workflow['nodes'] = [];
  const ruleNodes: Workflow['nodes'] = [];
  const approvalNodes: Workflow['nodes'] = [];
  const commandNodes: Workflow['nodes'] = [];

  for (const node of workflow.nodes) {
    nodeById.set(node.id, node);
    if (node.type === manualTriggerNode.type) triggerNodes.push(node);
    else if (node.type === RULE_EVALUATE_NODE_TYPE) ruleNodes.push(node);
    else if (node.type === APPROVAL_NODE_TYPE) approvalNodes.push(node);
    else if (node.type === HOST_COMMAND_NODE_TYPE) commandNodes.push(node);
  }

  if (triggerNodes.length !== 1) {
    throw new OltpDomainError(
      'UNSUPPORTED_WORKFLOW_TOPOLOGY',
      422,
      'Governance workflow must contain exactly one manualTrigger node'
    );
  }
  if (approvalNodes.length > 1) {
    throw new OltpDomainError(
      'UNSUPPORTED_WORKFLOW_TOPOLOGY',
      422,
      'Governance workflow supports at most one approval node'
    );
  }
  if (commandNodes.length > 1) {
    throw new OltpDomainError(
      'UNSUPPORTED_WORKFLOW_TOPOLOGY',
      422,
      'Governance workflow supports at most one hostCommand node'
    );
  }

  for (const cmdNode of commandNodes) {
    const params = isPlainObject(cmdNode.parameters) ? cmdNode.parameters : {};
    if (
      params.commandType !== GOVERNANCE_COMMIT_COMMAND_TYPE ||
      params.step !== GOVERNANCE_COMMIT_STEP_ID
    ) {
      throw new OltpDomainError(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY',
        422,
        `hostCommand node "${cmdNode.id}" must use commandType="${GOVERNANCE_COMMIT_COMMAND_TYPE}" and step="${GOVERNANCE_COMMIT_STEP_ID}"`
      );
    }
    if (params.operationId !== '={{ $json.operationId }}') {
      throw new OltpDomainError(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY',
        422,
        `hostCommand node "${cmdNode.id}" must bind operationId to "={{ $json.operationId }}"`
      );
    }
  }

  for (const approvalNode of approvalNodes) {
    const params = isPlainObject(approvalNode.parameters) ? approvalNode.parameters : {};
    if (params.operationId !== '={{ $json.operationId }}') {
      throw new OltpDomainError(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY',
        422,
        `approval node "${approvalNode.id}" must bind operationId to "={{ $json.operationId }}"`
      );
    }
  }

  if (expectedPin) {
    for (const ruleNode of ruleNodes) {
      const params = isPlainObject(ruleNode.parameters) ? ruleNode.parameters : {};
      if (
        params.ruleId !== expectedPin.ruleId ||
        params.revision !== expectedPin.revision
      ) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `ruleEvaluate node "${ruleNode.id}" must reference pinned rule "${expectedPin.ruleId}" revision ${expectedPin.revision}`
        );
      }
      if (
        expectedPin.contentDigest !== undefined &&
        params.contentDigest !== undefined &&
        params.contentDigest !== expectedPin.contentDigest
      ) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `ruleEvaluate node "${ruleNode.id}" contentDigest does not match pinned rule digest`
        );
      }
    }
  }

  const outgoingByNode = new Map<string, Workflow['connections']>();
  for (const conn of workflow.connections) {
    const list = outgoingByNode.get(conn.from.node) ?? [];
    list.push(conn);
    outgoingByNode.set(conn.from.node, list);
  }

  const assertOnlyNoOpReachable = (startNodeIds: string[], context: string): void => {
    const visited = new Set<string>();
    const stack = [...startNodeIds];
    while (stack.length > 0) {
      const id = stack.pop()!;
      if (visited.has(id)) continue;
      visited.add(id);
      const node = nodeById.get(id);
      if (!node || node.type !== noOpNode.type) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `${context} may only reach noOp terminal nodes (found "${id}" of type "${node?.type ?? 'unknown'}")`
        );
      }
      for (const conn of outgoingByNode.get(id) ?? []) {
        stack.push(conn.to.node);
      }
    }
  };

  const approvalNode = approvalNodes[0];
  const cmdNode = commandNodes[0];

  if (approvalNode) {
    if (!cmdNode) {
      throw new OltpDomainError(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY',
        422,
        'Governance workflow with an approval node must include a hostCommand commit node'
      );
    }

    const approvalEdges = outgoingByNode.get(approvalNode.id) ?? [];
    const approvedTargets: string[] = [];
    const nonApprovedTargets: string[] = [];

    for (const edge of approvalEdges) {
      if (
        edge.from.port !== 'main' ||
        (edge.from.index !== 0 &&
          edge.from.index !== 1 &&
          edge.from.index !== 2 &&
          edge.from.index !== 3)
      ) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `Unsupported approval output port/index (${edge.from.port}[${edge.from.index}])`
        );
      }
      if (edge.from.index === 0) approvedTargets.push(edge.to.node);
      else nonApprovedTargets.push(edge.to.node);
    }

    if (approvedTargets.length !== 1) {
      throw new OltpDomainError(
        'UNSUPPORTED_WORKFLOW_TOPOLOGY',
        422,
        'Approval Approved branch (output 0) must have exactly one outgoing edge to the hostCommand node'
      );
    }

    // Trace Approved branch through zero or more single-outgoing noOp nodes directly to cmdNode.
    const seen = new Set<string>();
    let currId = approvedTargets[0]!;
    while (currId !== cmdNode.id) {
      if (seen.has(currId)) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          'Approval Approved branch contains a cycle before reaching hostCommand'
        );
      }
      seen.add(currId);
      const currNode = nodeById.get(currId);
      if (!currNode || currNode.type !== noOpNode.type) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `Approval Approved branch must reach hostCommand "${cmdNode.id}" directly or via noOp nodes`
        );
      }
      const nextEdges = outgoingByNode.get(currId) ?? [];
      if (nextEdges.length !== 1) {
        throw new OltpDomainError(
          'UNSUPPORTED_WORKFLOW_TOPOLOGY',
          422,
          `Approval Approved branch node "${currId}" must have exactly one outgoing edge to hostCommand`
        );
      }
      currId = nextEdges[0]!.to.node;
    }

    assertOnlyNoOpReachable(nonApprovedTargets, 'Approval non-approved branch');
  }

  if (cmdNode) {
    const cmdTargets = (outgoingByNode.get(cmdNode.id) ?? []).map((e) => e.to.node);
    assertOnlyNoOpReachable(cmdTargets, 'hostCommand outgoing branch');
  }

  // Ensure no single branch output of trigger/ruleEvaluate fans out to both approval and hostCommand in parallel.
  if (approvalNode && cmdNode) {
    for (const srcNode of [...triggerNodes, ...ruleNodes]) {
      const grouped = new Map<string, string[]>();
      for (const edge of outgoingByNode.get(srcNode.id) ?? []) {
        const key = `${edge.from.port}:${edge.from.index}`;
        const targets = grouped.get(key) ?? [];
        targets.push(edge.to.node);
        grouped.set(key, targets);
      }
      for (const [key, startTargets] of grouped) {
        const visited = new Set<string>();
        const stack = [...startTargets];
        let reachesApproval = false;
        let reachesCmd = false;
        while (stack.length > 0) {
          const id = stack.pop()!;
          if (visited.has(id)) continue;
          visited.add(id);
          if (id === approvalNode.id) {
            reachesApproval = true;
            continue;
          }
          if (id === cmdNode.id) {
            reachesCmd = true;
            continue;
          }
          // Do not cross downstream ruleEvaluate branches; mutually exclusive outputs (e.g., matched -> approval, unmatched -> commit_cmd) are valid.
          if (nodeById.get(id)?.type === RULE_EVALUATE_NODE_TYPE) {
            continue;
          }
          for (const edge of outgoingByNode.get(id) ?? []) {
            stack.push(edge.to.node);
          }
        }
        if (reachesApproval && reachesCmd) {
          throw new OltpDomainError(
            'UNSUPPORTED_WORKFLOW_TOPOLOGY',
            422,
            `Branch "${srcNode.id}" (${key}) cannot fan out to both approval and hostCommand in parallel`
          );
        }
      }
    }
  }
}

export interface BuildGovernanceWorkflowInput {
  definitionId: string;
  revision: number;
  name: string;
  pinnedRuleId: string;
  pinnedRuleRevision: number;
  pinnedRuleContentDigest: string;
  approvalPolicyId: string;
  approvalPolicyRevision: number;
  autoCommitWhenUnmatched: boolean;
}

export function buildGovernanceWorkflowDefinition(
  input: BuildGovernanceWorkflowInput
): { workflow: Workflow; contentDigest: string } {
  const connections: Workflow['connections'] = [
    {
      id: 'c_trigger_rule',
      from: { node: 'trigger', port: 'main', index: 0 },
      to: { node: 'rule_eval', port: 'main', index: 0 },
    },
    {
      id: 'c_rule_matched_approval',
      from: { node: 'rule_eval', port: 'main', index: 0 },
      to: { node: 'approval', port: 'main', index: 0 },
    },
    {
      id: 'c_rule_unmatched',
      from: { node: 'rule_eval', port: 'main', index: 1 },
      to: {
        node: input.autoCommitWhenUnmatched ? 'commit_cmd' : 'done',
        port: 'main',
        index: 0,
      },
    },
    {
      id: 'c_approval_approved_commit',
      from: { node: 'approval', port: 'main', index: 0 },
      to: { node: 'commit_cmd', port: 'main', index: 0 },
    },
    {
      id: 'c_approval_rejected_done',
      from: { node: 'approval', port: 'main', index: 1 },
      to: { node: 'done', port: 'main', index: 0 },
    },
    {
      id: 'c_approval_expired_done',
      from: { node: 'approval', port: 'main', index: 2 },
      to: { node: 'done', port: 'main', index: 0 },
    },
    {
      id: 'c_approval_canceled_done',
      from: { node: 'approval', port: 'main', index: 3 },
      to: { node: 'done', port: 'main', index: 0 },
    },
    {
      id: 'c_commit_succeeded_done',
      from: { node: 'commit_cmd', port: 'main', index: 0 },
      to: { node: 'done', port: 'main', index: 0 },
    },
    {
      id: 'c_commit_refused_done',
      from: { node: 'commit_cmd', port: 'main', index: 1 },
      to: { node: 'done', port: 'main', index: 0 },
    },
  ];

  const workflow: Workflow = {
    schema: 'draflow/v1',
    id: `${input.definitionId}@r${input.revision}`,
    name: input.name,
    settings: {
      joinOrder: 'id-v1',
      saveExecutionData: 'all',
    },
    nodes: [
      {
        id: 'trigger',
        type: manualTriggerNode.type,
        typeVersion: manualTriggerNode.version,
        name: 'Governance Trigger',
        position: { x: 0, y: 0 },
        parameters: {},
      },
      {
        id: 'rule_eval',
        type: RULE_EVALUATE_NODE_TYPE,
        typeVersion: 1,
        name: 'Evaluate Governance Rule',
        position: { x: 240, y: 0 },
        parameters: {
          ruleId: input.pinnedRuleId,
          revision: input.pinnedRuleRevision,
          contentDigest: input.pinnedRuleContentDigest,
          inputs: {},
          trace: 'conditions',
          resultField: 'rule',
        },
      },
      {
        id: 'approval',
        type: APPROVAL_NODE_TYPE,
        typeVersion: 1,
        name: 'Human Approval',
        position: { x: 480, y: -80 },
        parameters: {
          operationId: '={{ $json.operationId }}',
          approvalStepId: GOVERNANCE_APPROVAL_STEP_ID,
          policyId: input.approvalPolicyId,
          policyRevision: input.approvalPolicyRevision,
          occurrence: 1,
        },
      },
      {
        id: 'commit_cmd',
        type: HOST_COMMAND_NODE_TYPE,
        typeVersion: 1,
        name: 'Host Business Commit',
        position: { x: 740, y: -80 },
        parameters: {
          commandType: GOVERNANCE_COMMIT_COMMAND_TYPE,
          step: GOVERNANCE_COMMIT_STEP_ID,
          operationId: '={{ $json.operationId }}',
          input: {},
        },
      },
      {
        id: 'done',
        type: noOpNode.type,
        typeVersion: noOpNode.version,
        name: 'Done',
        position: { x: 980, y: 0 },
        parameters: {},
      },
    ],
    connections,
  };

  const registry = createGovernanceNodeRegistry(() => undefined);
  assertGovernanceWorkflowAllowed(workflow, registry);
  const contentDigest = computeCanonicalDigest(workflow);
  return { workflow, contentDigest };
}

export interface DraflowStepResult {
  runResult: RunResult;
  checkpoint: Checkpoint | null;
  waitKind: 'approval' | 'command' | null;
  approvalWait: ApprovalWaitRequest | null;
  commandWait: HostCommandWaitRequest | null;
  ruleEvidence: Record<string, unknown> | null;
}

function extractSafeRuleEvidence(
  runResult: RunResult,
  workflow: Workflow
): Record<string, unknown> | null {
  const candidateNodeIds = [
    ...workflow.nodes
      .filter((node) => node.type === RULE_EVALUATE_NODE_TYPE)
      .map((node) => node.id),
    'rule_eval',
  ];
  let tasks: RunResult['runData'][string] | undefined;
  for (const nodeId of new Set(candidateNodeIds)) {
    const found = runResult.runData?.[nodeId];
    if (Array.isArray(found) && found.length > 0) {
      tasks = found;
      break;
    }
  }
  if (!Array.isArray(tasks) || tasks.length === 0) {
    return null;
  }
  const last = tasks[tasks.length - 1];
  const main = last?.output?.main;
  if (!Array.isArray(main)) {
    return null;
  }
  const matchedItems = main[0];
  const unmatchedItems = main[1];
  const matched = Array.isArray(matchedItems) && matchedItems.length > 0;
  const sampleItem = matched ? matchedItems[0] : unmatchedItems?.[0];
  const ruleOut =
    sampleItem?.json && isPlainObject(sampleItem.json.rule)
      ? (sampleItem.json.rule as Record<string, unknown>)
      : null;
  const evidenceDef =
    ruleOut?.evidence &&
    isPlainObject(ruleOut.evidence) &&
    isPlainObject(ruleOut.evidence.definition)
      ? (ruleOut.evidence.definition as Record<string, unknown>)
      : null;
  return {
    matched,
    status: ruleOut?.status ?? (matched ? 'matched' : 'notMatched'),
    ruleId: evidenceDef?.id ?? null,
    revision: evidenceDef?.revision ?? null,
    contentDigest: evidenceDef?.contentDigest ?? null,
  };
}

export async function runDraflowStep(options: {
  runId: string;
  workflow: Workflow;
  resolveRule: (ref: RuleReference) => ResolvedRuleDefinition | undefined | Promise<ResolvedRuleDefinition | undefined>;
  triggerPayload?: JsonObject;
  checkpoint?: Checkpoint;
  resume?: WaitResult;
  pinData?: Workflow['pinData'];
}): Promise<DraflowStepResult> {
  const registry = createGovernanceNodeRegistry(async (ref) => options.resolveRule(ref));
  assertGovernanceWorkflowAllowed(options.workflow, registry);

  let suspendedCheckpoint: Checkpoint | null = null;
  let suspensionRequest: SuspensionRequest | null = null;

  const persistence: ExecutionPersistence = {
    checkpoint: options.checkpoint,
    resume: options.resume,
    suspend(state, request) {
      suspendedCheckpoint = structuredClone(state);
      suspensionRequest = structuredClone(request);
    },
  };

  const engine = new ExecutionEngine({
    registry,
    persistence,
  });

  const handle = engine.run(options.workflow, {
    runId: options.runId,
    mode: 'trigger',
    pinData: options.pinData,
    triggerData:
      options.checkpoint || !options.triggerPayload
        ? undefined
        : { main: [[{ json: options.triggerPayload }]] },
  });

  const runResult = await handle.done;

  let waitKind: 'approval' | 'command' | null = null;
  let approvalWait: ApprovalWaitRequest | null = null;
  let commandWait: HostCommandWaitRequest | null = null;

  const req = suspensionRequest as SuspensionRequest | null;
  if (req && req.mode === 'host') {
    if (req.kind === APPROVAL_WAIT_KIND) {
      const parsed = parseApprovalWaitRequest(req.request);
      if (!parsed.ok) {
        throw new OltpDomainError(
          'INVALID_WORKFLOW_STATE',
          500,
          `Invalid approval wait request: ${parsed.reason}`
        );
      }
      waitKind = 'approval';
      approvalWait = parsed.request;
    } else if (req.kind === HOST_COMMAND_WAIT_KIND) {
      const parsed = parseHostCommandWaitRequest(req.request);
      if (!parsed.ok) {
        throw new OltpDomainError(
          'INVALID_WORKFLOW_STATE',
          500,
          `Invalid host command wait request: ${parsed.reason}`
        );
      }
      waitKind = 'command';
      commandWait = parsed.request;
    } else {
      throw new OltpDomainError(
        'UNSUPPORTED_WAIT_KIND',
        500,
        `Unsupported Draflow host wait kind: ${req.kind}`
      );
    }
  }

  return {
    runResult,
    checkpoint: suspendedCheckpoint,
    waitKind,
    approvalWait,
    commandWait,
    ruleEvidence: extractSafeRuleEvidence(runResult, options.workflow),
  };
}

export function buildApprovalResumeData(decision: ApprovalDecision): JsonObject {
  return {
    requestId: decision.requestId,
    operationId: decision.operationId,
    approvalStepId: decision.approvalStepId,
    occurrence: decision.occurrence,
    result: decision.result,
    decidedAt: decision.decidedAt,
    recordRef: decision.recordRef,
    ...(decision.reason !== undefined ? { reason: decision.reason } : {}),
  };
}

export function buildHostCommandResumeData(params: {
  commandId: string;
  type: string;
  step: string;
  operationId: string;
  outcome: Exclude<HostCommandOutcome, { status: 'retryable' }>;
}): JsonObject {
  return {
    commandId: params.commandId,
    type: params.type,
    step: params.step,
    operationId: params.operationId,
    outcome:
      params.outcome.status === 'succeeded'
        ? {
            status: 'succeeded',
            data: params.outcome.data,
            replayed: params.outcome.replayed,
          }
        : {
            status: 'refused',
            reason: params.outcome.reason,
          },
  };
}
