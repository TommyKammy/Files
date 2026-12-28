import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  cancelGovernanceOperation,
  decideGovernanceApproval,
  formatGovernanceDecisionSummary,
  getGovernanceOperation,
  listGovernanceApprovals,
  listGovernanceRules,
  listGovernanceWorkflows,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  triggerGovernanceEvent,
  type GovernanceOperationBundleDto,
} from '../src/lib/files-api/governance';

interface RecordedCall {
  url: string;
  method: string;
  headers: Headers;
  body: string | null;
}

async function withMockFetch<T>(
  fn: (calls: RecordedCall[]) => Promise<T>
): Promise<T> {
  const originalFetch = globalThis.fetch;
  const calls: RecordedCall[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      headers: new Headers(init?.headers),
      body: typeof init?.body === 'string' ? init.body : null,
    });
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function makeBundle(
  status: GovernanceOperationBundleDto['operation']['status'],
  extras?: {
    failureCode?: string | null;
    decisionReason?: string | null;
  }
): GovernanceOperationBundleDto {
  const now = '2026-12-21T00:00:00.000Z';
  return {
    operation: {
      id: 'op-12345678-abcdef',
      triggerEvent: 'file.share_requested',
      definitionId: 'wf-share',
      definitionRevision: 1,
      targetType: 'file',
      targetId: 'file-1',
      targetName: 'contract.pdf',
      targetVersion: '1',
      requestedBy: 'user-1',
      requestedByName: 'Dev Member',
      purpose: 'share_allow',
      actionPayload: {},
      status,
      attemptCount: 1,
      result: null,
      failureCode: extras?.failureCode ?? null,
      failureReason: null,
      committedAt: status === 'committed' ? now : null,
      canceledAt: status === 'canceled' ? now : null,
      canceledBy: null,
      createdAt: now,
      updatedAt: now,
    },
    run: {
      id: 'run-1',
      operationId: 'op-12345678-abcdef',
      definitionId: 'wf-share',
      definitionRevision: 1,
      status: status === 'committed' ? 'completed' : status,
      waitKind: null,
      ruleEvidence: { matched: true },
      errorMessage: null,
      createdAt: now,
      updatedAt: now,
    },
    approval: {
      id: 'req-1',
      operationId: 'op-12345678-abcdef',
      runId: 'run-1',
      approvalStepId: 'approval',
      occurrence: 1,
      policyId: 'pol-1',
      policyRevision: 1,
      definitionId: 'wf-share',
      definitionRevision: 1,
      targetType: 'file',
      targetId: 'file-1',
      targetName: 'contract.pdf',
      targetVersion: '1',
      purpose: 'share_allow',
      requestedBy: 'user-1',
      requestedByName: 'Dev Member',
      status: status === 'rejected' ? 'rejected' : 'approved',
      decidedBy: 'sec-1',
      decidedByName: 'Dev Sec',
      decidedAt: now,
      decisionReason: extras?.decisionReason ?? null,
      receiptDigest: 'sha256:abcdef123456',
      expiresAt: now,
      createdAt: now,
      updatedAt: now,
    },
  };
}

test('governance API client sends expected paths, methods, query params, and headers', async () => {
  await withMockFetch(async (calls) => {
    await listGovernanceRules({ limit: 20 });
    await publishGovernanceRule({ id: 'r1', revision: 1 });
    await listGovernanceWorkflows({ limit: 10 });
    await publishGovernanceWorkflow({
      definitionId: 'wf-1',
      revision: 1,
      name: 'Share WF',
      triggerEvent: 'file.share_requested',
      pinnedRuleId: 'r1',
      pinnedRuleRevision: 1,
      approvalPolicyId: 'pol-1',
      approvalPolicyRevision: 1,
    });
    await triggerGovernanceEvent(
      { triggerEvent: 'file.share_requested', targetFileId: 'f1' },
      { idempotencyKey: 'idem-abc' }
    );
    await getGovernanceOperation('op/1');
    await cancelGovernanceOperation('op/1');
    await listGovernanceApprovals({ status: 'pending', limit: 50 });
    await listGovernanceApprovals({ status: 'all' });
    await decideGovernanceApproval('req/1', {
      decision: 'rejected',
      reason: 'returned',
      expectedTargetVersion: '2',
    });

    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.url}`),
      [
        'GET /api/governance/rules?limit=20',
        'POST /api/governance/rules',
        'GET /api/governance/workflows?limit=10',
        'POST /api/governance/workflows',
        'POST /api/governance/events',
        'GET /api/governance/operations/op%2F1',
        'POST /api/governance/operations/op%2F1/cancel',
        'GET /api/governance/approvals?status=pending&limit=50',
        'GET /api/governance/approvals',
        'POST /api/governance/approvals/req%2F1/decide',
      ]
    );
    assert.equal(calls[4]?.headers.get('idempotency-key'), 'idem-abc');
    assert.deepEqual(JSON.parse(calls[1]?.body ?? '{}'), { rule: { id: 'r1', revision: 1 } });
    assert.deepEqual(JSON.parse(calls[9]?.body ?? '{}'), {
      decision: 'rejected',
      reason: 'returned',
      expectedTargetVersion: '2',
    });
  });
});

test('formatGovernanceDecisionSummary distinguishes committed, host refused, and rejected/returned', () => {
  const committed = formatGovernanceDecisionSummary(makeBundle('committed'));
  assert.equal(committed.tone, 'success');
  assert.match(committed.text, /committed/);

  const refused = formatGovernanceDecisionSummary(
    makeBundle('refused', { failureCode: 'ACCESS_REVOKED' })
  );
  assert.equal(refused.tone, 'warning');
  assert.match(refused.text, /refused/);
  assert.match(refused.text, /ACCESS_REVOKED/);

  const returned = formatGovernanceDecisionSummary(
    makeBundle('rejected', { decisionReason: 'returned' })
  );
  assert.equal(returned.tone, 'warning');
  assert.match(returned.text, /returned/);

  const rejected = formatGovernanceDecisionSummary(makeBundle('rejected'));
  assert.equal(rejected.tone, 'warning');
  assert.match(rejected.text, /rejected/);
  assert.doesNotMatch(rejected.text, /returned/);
});

test('admin governance route renders AdminGovernancePageClient with CSP connection() guard and mounts AdminGovernanceApprovalsSection', () => {
  const pageSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/app/admin/governance/page.tsx'),
    'utf8'
  );
  const clientSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/admin/AdminGovernancePageClient.tsx'),
    'utf8'
  );
  assert.match(pageSrc, /await\s+connection\(\)/);
  assert.match(pageSrc, /AdminGovernancePageClient/);
  assert.match(clientSrc, /AdminGovernanceApprovalsSection/);
  assert.match(clientSrc, /governance-access-denied/);
});
