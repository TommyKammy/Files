import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { ApiClientError } from '../src/lib/files-api/core';
import {
  cancelGovernanceOperation,
  decideGovernanceApproval,
  formatGovernanceConflictNotice,
  formatGovernanceDecideError,
  formatGovernanceDecisionSummary,
  getGovernanceOperation,
  getGovernanceReloadConflictCode,
  isGovernanceVersionConflictError,
  listGovernanceApprovals,
  listGovernanceRules,
  listGovernanceWorkflows,
  publishGovernanceRule,
  publishGovernanceWorkflow,
  runGovernanceConflictReload,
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

  const versionMismatch = formatGovernanceDecisionSummary(
    makeBundle('refused', { failureCode: 'TARGET_VERSION_MISMATCH' })
  );
  assert.equal(versionMismatch.tone, 'warning');
  assert.match(versionMismatch.text, /TARGET_VERSION_MISMATCH/);
  assert.match(versionMismatch.text, /新しい版/);
  assert.match(versionMismatch.text, /再申請/);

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

test('governance decide error helper flags 409 VERSION_CONFLICT / terminal / expired for reload without auto-retry', async () => {
  const conflictErr = new ApiClientError(409, 'Version conflict', 'VERSION_CONFLICT');
  assert.equal(isGovernanceVersionConflictError(conflictErr), true);
  assert.equal(getGovernanceReloadConflictCode(conflictErr), 'VERSION_CONFLICT');
  const formattedConflict = formatGovernanceDecideError(conflictErr);
  assert.equal(formattedConflict.tone, 'warning');
  assert.equal(formattedConflict.shouldReload, true);
  assert.equal(formattedConflict.conflictCode, 'VERSION_CONFLICT');
  assert.match(formattedConflict.text, /再読み込みしています/);
  assert.match(formattedConflict.text, /VERSION_CONFLICT/);

  // R2-07 & R3-07: Concurrent double approval, commit, and expiration codes also trigger reload
  for (const code of [
    'OPERATION_ALREADY_TERMINAL',
    'OPERATION_ALREADY_COMMITTED',
    'APPROVAL_EXPIRED',
  ]) {
    const err = new ApiClientError(409, code, code);
    assert.equal(getGovernanceReloadConflictCode(err), code);
    const formatted = formatGovernanceDecideError(err);
    assert.equal(formatted.shouldReload, true);
    assert.equal(formatted.conflictCode, code);
    assert.match(formatted.text, new RegExp(code));
  }

  assert.equal(formatGovernanceConflictNotice('reloaded').tone, 'warning');
  assert.match(formatGovernanceConflictNotice('reloaded').text, /再読み込みしました/);
  assert.equal(formatGovernanceConflictNotice('reload_skipped').tone, 'warning');
  assert.match(formatGovernanceConflictNotice('reload_skipped').text, /承認キュータブへ戻り/);
  assert.equal(formatGovernanceConflictNotice('reload_failed').tone, 'error');
  assert.match(formatGovernanceConflictNotice('reload_failed').text, /再読み込みに失敗/);

  // R2-06 & R2-09: runGovernanceConflictReload skips list fetch when tab switched and surfaces real failures
  let listCalls = 0;
  const notices: Array<{ tone: string; text: string }> = [];
  const skipped = await runGovernanceConflictReload({
    conflictCode: 'OPERATION_ALREADY_TERMINAL',
    isApprovalsTabActive: () => false,
    reloadApprovals: async () => {
      listCalls += 1;
      return true;
    },
    isDetailOpenForOperation: () => false,
    reloadDetail: async () => true,
    isStillActive: () => true,
    onNotice: (n) => {
      notices.push(n);
    },
  });
  assert.equal(skipped, 'reload_skipped');
  assert.equal(listCalls, 0);
  assert.match(notices.at(-1)?.text ?? '', /承認キュータブへ戻り/);

  const failed = await runGovernanceConflictReload({
    conflictCode: 'VERSION_CONFLICT',
    isApprovalsTabActive: () => true,
    reloadApprovals: async () => false,
    isDetailOpenForOperation: () => false,
    reloadDetail: async () => true,
    isStillActive: () => true,
    onNotice: (n) => {
      notices.push(n);
    },
  });
  assert.equal(failed, 'reload_failed');
  assert.equal(notices.at(-1)?.tone, 'error');
  assert.match(notices.at(-1)?.text ?? '', /再読み込みに失敗/);

  const componentSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/admin/AdminGovernanceApprovalsSection.tsx'),
    'utf8'
  );
  assert.match(componentSrc, /runGovernanceConflictReload/);
  assert.match(componentSrc, /row\.targetVersion/);
  const cancelSection = componentSrc.slice(componentSrc.indexOf('async function handleCancelOperation'));
  assert.match(cancelSection, /runGovernanceConflictReload/);

  const badReqErr = new ApiClientError(400, 'Bad input', 'INVALID_REQUEST');
  assert.equal(isGovernanceVersionConflictError(badReqErr), false);
  const formattedBad = formatGovernanceDecideError(badReqErr);
  assert.equal(formattedBad.tone, 'error');
  assert.equal(formattedBad.shouldReload, false);
  assert.match(formattedBad.text, /INVALID_REQUEST/);

  const serverErr = new ApiClientError(500, 'Boom');
  assert.equal(formatGovernanceDecideError(serverErr).shouldReload, false);

  // R6-07: Verify AdminGovernanceApprovalsSection guards unmounted callbacks & conflict reloads
  assert.match(componentSrc, /const mountedRef = useRef\(true\);/);
  assert.match(componentSrc, /mountedRef\.current = false;[\s\S]*?scopeGenRef\.current \+= 1;/);
  assert.match(
    componentSrc,
    /const purgeGovernanceState = useCallback\([\s\S]*?if \(!mountedRef\.current\) return;/
  );
  assert.match(
    componentSrc,
    /isStillActive: \(\) =>[\s\S]*?mountedRef\.current &&[\s\S]*?!authRevokedRef\.current &&[\s\S]*?scopeGenRef\.current === scopeGen/
  );

  // Verify runGovernanceConflictReload triggers 0 reloads/notices when inactive (unmounted)
  let inactiveReloads = 0;
  let inactiveDetailReloads = 0;
  let inactiveNotices = 0;
  const inactiveResult = await runGovernanceConflictReload({
    conflictCode: 'VERSION_CONFLICT',
    isApprovalsTabActive: () => true,
    reloadApprovals: async () => {
      inactiveReloads += 1;
      return true;
    },
    isDetailOpenForOperation: () => true,
    reloadDetail: async () => {
      inactiveDetailReloads += 1;
      return true;
    },
    isStillActive: () => false,
    onNotice: () => {
      inactiveNotices += 1;
    },
  });
  assert.equal(inactiveResult, 'aborted');
  assert.equal(inactiveReloads, 0);
  assert.equal(inactiveDetailReloads, 0);
  assert.equal(inactiveNotices, 0);

  // R7-10: 400 EXPECTED_VERSION_REQUIRED triggers reload recovery
  assert.equal(
    getGovernanceReloadConflictCode(
      new ApiClientError(400, 'expectedTargetVersion required', 'EXPECTED_VERSION_REQUIRED')
    ),
    'EXPECTED_VERSION_REQUIRED'
  );
  assert.equal(
    isGovernanceVersionConflictError(
      new ApiClientError(400, 'expectedTargetVersion required', 'EXPECTED_VERSION_REQUIRED')
    ),
    true
  );

  // R7-07: Approvals filter switch tracks approvalsLoadedFilter and disables mismatched actions
  assert.match(componentSrc, /approvalsLoadedFilter/);
  assert.match(
    componentSrc,
    /approvalsLoadedFilterRef\.current !== statusFilterRef\.current/
  );
  // R8-09: Conflicted operations remain disabled & guarded until loadApprovals succeeds
  assert.match(componentSrc, /staleConflictOpIdsRef\.current\.has\(opId\)/);
  assert.match(componentSrc, /markStaleConflictOp\(opId\);/);
  assert.match(
    componentSrc,
    /const actionDisabled = rowBusy \|\| filterMismatch \|\| rowStaleConflict;/
  );
  assert.match(componentSrc, /disabled=\{actionDisabled\}/);
  // R9-06 & R9-07: Terminal decisions mark operation stale until reload succeeds, and detail cancel button honors staleConflictOpIds
  assert.match(
    componentSrc,
    /if \(bundle\.operation\.status !== 'pending_approval'\) \{\s*markStaleConflictOp\(opId\);/
  );
  assert.match(
    componentSrc,
    /const bundle = await cancelGovernanceOperation\(operationId\);[\s\S]*?markStaleConflictOp\(operationId\);/
  );
  assert.match(
    componentSrc,
    /governance-detail-cancel-btn[\s\S]*?staleDetailOpIds\.has\(detailBundle\.operation\.id\)/
  );
  // R10-01 & R10-02: markStaleConflictOp invalidates pre-decision list & detail GETs;
  // decision/cancel success invalidates pre-decision detail GET before applying bundle.
  assert.match(
    componentSrc,
    /const markStaleConflictOp = useCallback\([\s\S]*?approvalsReqIdRef\.current \+= 1;[\s\S]*?detailReqIdRef\.current \+= 1;/
  );
  const detailInvalidations =
    componentSrc.match(
      /if \(detailOpenRef\.current && detailOperationIdRef\.current === bundle\.operation\.id\) \{\s*detailReqIdRef\.current \+= 1;/g
    ) ?? [];
  assert.equal(detailInvalidations.length, 2);

  // R12-02: Superseded reloadApprovals or reloadDetail aborts WITHOUT emitting a failure notice
  let supersededNotices = 0;
  let supersededDetailCalls = 0;
  const supersededListResult = await runGovernanceConflictReload({
    conflictCode: 'OPERATION_ALREADY_TERMINAL',
    isApprovalsTabActive: () => true,
    reloadApprovals: async () => 'superseded',
    isDetailOpenForOperation: () => true,
    reloadDetail: async () => {
      supersededDetailCalls += 1;
      return 'reloaded';
    },
    isStillActive: () => true,
    onNotice: () => {
      supersededNotices += 1;
    },
  });
  assert.equal(supersededListResult, 'aborted');
  // R14-02: A superseded list reload must NOT skip reloading an open detail modal.
  assert.equal(supersededDetailCalls, 1);
  assert.equal(supersededNotices, 0);

  const supersededDetailResult = await runGovernanceConflictReload({
    conflictCode: 'VERSION_CONFLICT',
    isApprovalsTabActive: () => true,
    reloadApprovals: async () => 'reloaded',
    isDetailOpenForOperation: () => true,
    reloadDetail: async () => 'superseded',
    isStillActive: () => true,
    onNotice: () => {
      supersededNotices += 1;
    },
  });
  assert.equal(supersededDetailResult, 'aborted');
  assert.equal(supersededNotices, 0);

  // Verify AdminGovernanceApprovalsSection fences decision notices with decisionNoticeGenRef and loadApprovalsDetailed
  assert.match(componentSrc, /const decisionNoticeGenRef = useRef\(0\);/);
  assert.match(componentSrc, /const loadApprovalsDetailed = useCallback\(/);
  assert.match(
    componentSrc,
    /reloadApprovals: \(\) => loadApprovalsDetailed\(statusFilterRef\.current\)/
  );
  assert.match(
    componentSrc,
    /decisionNoticeGenRef\.current === myNoticeGen/
  );
  assert.match(
    componentSrc,
    /async function reloadDetailForOperation\([\s\S]*?\): Promise<'reloaded' \| 'superseded' \| 'failed'>/
  );
});

interface MockVNode {
  type: unknown;
  props?: Record<string, unknown>;
}

function findVNodes(
  node: unknown,
  predicate: (vnode: MockVNode) => boolean,
  acc: MockVNode[] = []
): MockVNode[] {
  if (!node || typeof node !== 'object') return acc;
  if (Array.isArray(node)) {
    for (const item of node) findVNodes(item, predicate, acc);
    return acc;
  }
  const vnode = node as MockVNode;
  if (predicate(vnode)) acc.push(vnode);
  const children = vnode.props?.children;
  if (children !== undefined) findVNodes(children, predicate, acc);
  return acc;
}

function extractText(node: unknown): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (!node || typeof node !== 'object') return '';
  if (Array.isArray(node)) return node.map(extractText).join('');
  return extractText((node as MockVNode).props?.children);
}

function loadTsxModuleWithMocks<T>(
  sourceFilePath: string,
  mocks: Record<string, unknown>
): T {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const ts = require('typescript') as typeof import('typescript');
  const sourceText = fs.readFileSync(sourceFilePath, 'utf8');
  const result = ts.transpileModule(sourceText, {
    fileName: sourceFilePath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      moduleResolution: ts.ModuleResolutionKind.Node10,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
      allowSyntheticDefaultImports: true,
      strict: true,
      skipLibCheck: true,
    },
  });
  const mod = { exports: {} as T };
  const mockRequire = (id: string): unknown => {
    if (Object.prototype.hasOwnProperty.call(mocks, id)) {
      return mocks[id];
    }
    throw new Error(`Unexpected require in TSX test harness: ${id}`);
  };
  const fn = new Function('require', 'module', 'exports', result.outputText);
  fn(mockRequire, mod, mod.exports);
  return mod.exports;
}

test('R13-01 & R13-05: real AdminGovernanceApprovalsSection keeps list unlocked on out-of-order 409 and clears stale reloading notice on filter switch', async () => {
  const { createMockReact, mountHook } = await import(
    './helpers/react-hook-harness'
  );
  const componentPath = path.join(
    process.cwd(),
    'src/components/admin/AdminGovernanceApprovalsSection.tsx'
  );
  const makeApproval = (id: string, operationId: string) => ({
    id,
    operationId,
    runId: `run-${operationId}`,
    approvalStepId: 'step-1',
    occurrence: 1,
    policyId: 'pol-1',
    policyRevision: 1,
    definitionId: 'wf-1',
    definitionRevision: 1,
    targetType: 'file' as const,
    targetId: `file-${operationId}`,
    targetName: `file-${operationId}.pdf`,
    targetVersion: '1',
    purpose: 'external_share',
    requestedBy: 'user-req',
    requestedByName: 'Requester',
    status: 'pending' as const,
    decidedBy: null,
    decidedByName: null,
    decidedAt: null,
    decisionReason: null,
    receiptDigest: null,
    expiresAt: '2026-12-30T00:00:00.000Z',
    createdAt: '2026-12-28T00:00:00.000Z',
    updatedAt: '2026-12-28T00:00:00.000Z',
  });
  const makeOpBundle = (operationId: string, status: 'committed' | 'pending_approval') => ({
    operation: {
      id: operationId,
      triggerEvent: 'file.share_requested',
      definitionId: 'wf-1',
      definitionRevision: 1,
      targetType: 'file' as const,
      targetId: `file-${operationId}`,
      targetName: `file-${operationId}.pdf`,
      targetVersion: '1',
      requestedBy: 'user-req',
      purpose: 'external_share',
      actionPayload: {},
      status,
      attemptCount: 1,
      result: null,
      failureCode: null,
      failureReason: null,
      committedAt: status === 'committed' ? '2026-12-28T01:00:00.000Z' : null,
      canceledAt: null,
      canceledBy: null,
      createdAt: '2026-12-28T00:00:00.000Z',
      updatedAt: '2026-12-28T01:00:00.000Z',
    },
    run: {
      id: `run-${operationId}`,
      operationId,
      definitionId: 'wf-1',
      definitionRevision: 1,
      status: 'completed',
      waitKind: null,
      ruleEvidence: null,
      errorMessage: null,
      createdAt: '2026-12-28T00:00:00.000Z',
      updatedAt: '2026-12-28T01:00:00.000Z',
    },
    approval: null,
  });
  const adminUser = {
    id: 'admin-1',
    tenantId: 't-1',
    email: 'admin@example.com',
    name: 'Admin',
    role: 'sys_admin' as const,
    userType: 'member' as const,
  };
  const noopIcon = () => null;
  const jsxFactory = (type: unknown, props: Record<string, unknown> | null) => ({
    type,
    props: props ?? {},
  });

  // R13-01: A starts -> B starts & commits (B's GET pending) -> A returns 409
  // => fresh GET MUST run after A's 409, unlocking rows, while B's committed notice stays intact.
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    let rejectA!: (err: unknown) => void;
    let resolveB!: (bundle: ReturnType<typeof makeOpBundle>) => void;
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => 'gov-r13-01', Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': { ModalShell: () => null },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation,
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: {
          pending: '承認待ち',
          approved: '承認済み',
          rejected: '却下',
          expired: '期限切れ',
          canceled: 'キャンセル済み',
        },
        GOVERNANCE_OPERATION_STATUS_LABELS: { committed: 'committed' },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: (id: string) => {
          if (id === 'appr-A') {
            return new Promise((_res, rej) => {
              rejectA = rej;
            });
          }
          return new Promise((resolve) => {
            resolveB = resolve;
          });
        },
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    // Resolve initial GET #1
    assert.equal(listDeferreds.length, 1);
    listDeferreds[0]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const getRowApproveBtn = (opId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row, `Row ${opId} should exist`);
      const btn = findVNodes(
        row,
        (n) => n.props?.['data-testid'] === 'governance-approve-btn'
      )[0];
      assert.ok(btn, `Approve button for ${opId} should exist`);
      return btn;
    };

    (getRowApproveBtn('op-A').props!.onClick as () => void)();
    await harness.flush();
    (getRowApproveBtn('op-B').props!.onClick as () => void)();
    await harness.flush();

    // B commits first -> GET #2 starts and stays pending
    resolveB(makeOpBundle('op-B', 'committed'));
    await harness.flush();
    assert.equal(listDeferreds.length, 2);

    // A returns 409 -> invalidates GET #2 and MUST launch fresh GET #3
    rejectA(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
    await harness.flush();
    assert.equal(listDeferreds.length, 3);

    // Resolve stale GET #2 and fresh GET #3 (still containing a pending row C)
    const approvalC = makeApproval('appr-C', 'op-C');
    listDeferreds[1]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();
    listDeferreds[2]!.resolve({ approvals: [approvalC] });
    await harness.flush();

    // Fresh row C is unlocked (disabled === false) and B's committed notice is preserved!
    assert.equal(getRowApproveBtn('op-C').props?.disabled, false);
    const noticeNode = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(noticeNode);
    assert.match(extractText(noticeNode), /committed/);
    harness.unmount();
  }

  // R13-05: Filter switch during conflict reload clears the stuck "再読み込みしています..." notice
  // while preserving a completed notice from another operation.
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const approvalA = makeApproval('appr-A', 'op-A');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => 'gov-r13-05', Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': { ModalShell: () => null },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation,
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: {
          pending: '承認待ち',
          approved: '承認済み',
          rejected: '却下',
          expired: '期限切れ',
          canceled: 'キャンセル済み',
        },
        GOVERNANCE_OPERATION_STATUS_LABELS: { committed: 'committed' },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: async () => {
          throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        },
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalA] });
    await harness.flush();

    const approveBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-approve-btn'
    )[0];
    assert.ok(approveBtn);
    (approveBtn.props!.onClick as () => void)();
    await harness.flush();

    // Conflict reload started -> reloading notice visible
    assert.equal(listDeferreds.length, 2);
    let noticeNode = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(noticeNode);
    assert.match(extractText(noticeNode), /再読み込みしています/);

    // Switch filter pending -> approved
    const approvedFilterBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-filter-approved'
    )[0];
    assert.ok(approvedFilterBtn);
    (approvedFilterBtn.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(listDeferreds.length, 3);

    // Complete both GETs -> stuck reloading notice must stay cleared
    listDeferreds[1]!.resolve({ approvals: [approvalA] });
    listDeferreds[2]!.resolve({ approvals: [] });
    await harness.flush();

    noticeNode = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.equal(noticeNode, undefined);
    harness.unmount();
  }

  // R14-02: Open detail for B, B hits 409 then A hits 409 superseding B's list GET
  // => B's detail MUST still reload, and cancel stays disabled until B's detail GET resolves.
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const detailDeferreds: Array<{
      resolve: (bundle: ReturnType<typeof makeOpBundle>) => void;
    }> = [];
    let rejectA!: (err: unknown) => void;
    let rejectB!: (err: unknown) => void;
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => 'gov-r14-02', Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': {
        ModalShell: (props: Record<string, unknown>) => ({
          type: 'ModalShell',
          props,
        }),
      },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation: () =>
          new Promise((resolve) => {
            detailDeferreds.push({ resolve });
          }),
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: {
          pending: '承認待ち',
          approved: '承認済み',
          rejected: '却下',
          expired: '期限切れ',
          canceled: 'キャンセル済み',
        },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: (id: string) =>
          new Promise((_res, rej) => {
            if (id === 'appr-A') rejectA = rej;
            else rejectB = rej;
          }),
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const getRowBtn = (opId: string, testId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row, `Row ${opId} should exist`);
      const btn = findVNodes(row, (n) => n.props?.['data-testid'] === testId)[0];
      assert.ok(btn, `${testId} for ${opId} should exist`);
      return btn;
    };

    // Start A and B, open B detail modal
    (getRowBtn('op-A', 'governance-approve-btn').props!.onClick as () => void)();
    await harness.flush();
    (getRowBtn('op-B', 'governance-approve-btn').props!.onClick as () => void)();
    await harness.flush();
    (getRowBtn('op-B', 'governance-inspect-btn').props!.onClick as () => void)();
    await harness.flush();
    assert.equal(detailDeferreds.length, 1);
    detailDeferreds[0]!.resolve(makeOpBundle('op-B', 'pending_approval'));
    await harness.flush();

    // B hits 409 -> starts list GET #2; then A hits 409 -> supersedes GET #2, starts list GET #3
    rejectB(new ApiClientError(409, 'terminal', 'OPERATION_ALREADY_TERMINAL'));
    await harness.flush();
    assert.equal(listDeferreds.length, 2);
    rejectA(new ApiClientError(409, 'terminal', 'OPERATION_ALREADY_TERMINAL'));
    await harness.flush();
    assert.equal(listDeferreds.length, 3);

    // Resolve fresh GET #3 (A & B gone) and superseded GET #2
    listDeferreds[2]!.resolve({ approvals: [] });
    await harness.flush();
    listDeferreds[1]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    // B's detail reload MUST have started even though GET #2 was superseded!
    assert.equal(detailDeferreds.length, 2);
    // While detail reload #2 is pending, cancel button stays locked (not re-enabled by GET #3)
    const cancelBtnWhileLoading = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-detail-cancel-btn'
    )[0];
    if (cancelBtnWhileLoading) {
      assert.equal(cancelBtnWhileLoading.props?.disabled, true);
    }

    // Resolve detail #2 as committed -> cancel button disappears & no stuck reloading notice!
    detailDeferreds[1]!.resolve(makeOpBundle('op-B', 'committed'));
    await harness.flush();
    assert.equal(
      findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === 'governance-detail-cancel-btn'
      ).length,
      0
    );
    assert.equal(
      findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === 'governance-decision-notice'
      ).length,
      0
    );
    harness.unmount();
  }

  // R14-04 Case 1: Closing detail modal while detail reload is pending clears stuck reloading notice
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const detailDeferreds: Array<{
      resolve: (bundle: ReturnType<typeof makeOpBundle>) => void;
    }> = [];
    const approvalB = makeApproval('appr-B', 'op-B');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => 'gov-r14-04', Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': {
        ModalShell: (props: Record<string, unknown>) => ({
          type: 'ModalShell',
          props,
        }),
      },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation: () =>
          new Promise((resolve) => {
            detailDeferreds.push({ resolve });
          }),
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: async () => {
          throw new ApiClientError(409, 'terminal', 'OPERATION_ALREADY_TERMINAL');
        },
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalB] });
    await harness.flush();

    const inspectBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-inspect-btn'
    )[0];
    (inspectBtn!.props!.onClick as () => void)();
    await harness.flush();
    detailDeferreds[0]!.resolve(makeOpBundle('op-B', 'pending_approval'));
    await harness.flush();

    const approveBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-approve-btn'
    )[0];
    (approveBtn!.props!.onClick as () => void)();
    await harness.flush();
    listDeferreds[1]!.resolve({ approvals: [] });
    await harness.flush();
    assert.equal(detailDeferreds.length, 2);

    // Close modal before detail GET #2 settles -> resolve GET #2 -> notice cleared!
    const modalNode = findVNodes(
      harness.current,
      (n) => n.props?.label === 'ガバナンス操作詳細'
    )[0];
    assert.ok(modalNode);
    (modalNode.props!.onClose as () => void)();
    await harness.flush();
    detailDeferreds[1]!.resolve(makeOpBundle('op-B', 'committed'));
    await harness.flush();

    assert.equal(
      findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === 'governance-decision-notice'
      ).length,
      0
    );
    harness.unmount();
  }

  // R15-02: 409 -> list reload fails (500) -> open detail succeeds with fresh pending_approval
  // => enabled cancel button MUST invoke cancelGovernanceOperation instead of silently no-oping.
  {
    const reactRuntime = createMockReact();
    let listCallCount = 0;
    let cancelCalls = 0;
    const approvalA = makeApproval('appr-A', 'op-A');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => 'gov-r15-02', Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': {
        ModalShell: (props: Record<string, unknown>) => ({
          type: 'ModalShell',
          props,
        }),
      },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation: async (opId: string) => {
          cancelCalls += 1;
          return makeOpBundle(opId, 'committed');
        },
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation: async (opId: string) =>
          makeOpBundle(opId, 'pending_approval'),
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: async () => {
          listCallCount += 1;
          if (listCallCount === 1) {
            return { approvals: [approvalA] };
          }
          throw new ApiClientError(500, 'transient list error', 'INTERNAL_ERROR');
        },
        decideGovernanceApproval: async () => {
          throw new ApiClientError(409, 'conflict', 'VERSION_CONFLICT');
        },
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    // 1. Trigger 409 -> list reload fails transiently (staleConflictOpIds keeps op-A)
    const approveBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-approve-btn'
    )[0];
    (approveBtn!.props!.onClick as () => void)();
    await harness.flush();

    // 2. Open detail modal -> fresh pending_approval clears staleDetailOpIds for op-A
    const inspectBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-inspect-btn'
    )[0];
    (inspectBtn!.props!.onClick as () => void)();
    await harness.flush();

    const cancelBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-detail-cancel-btn'
    )[0];
    assert.ok(cancelBtn);
    assert.equal(cancelBtn.props?.disabled, false);

    // 3. Click enabled cancel button -> cancelGovernanceOperation MUST fire once
    (cancelBtn.props!.onClick as () => void)();
    await harness.flush();
    assert.equal(cancelCalls, 1);
    harness.unmount();
  }

  // R18-02: Concurrent approvals where A returns refused/TARGET_VERSION_MISMATCH and B commits
  // => BOTH notices remain visible regardless of completion order.
  for (const order of ['B_first', 'A_first'] as const) {
    const reactRuntime = createMockReact();
    let listCallCount = 0;
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');
    let resolveA!: (bundle: GovernanceOperationBundleDto) => void;
    let resolveB!: (bundle: GovernanceOperationBundleDto) => void;

    const refusedBundleA: GovernanceOperationBundleDto = {
      ...makeOpBundle('op-A', 'pending_approval'),
      operation: {
        ...makeOpBundle('op-A', 'pending_approval').operation,
        status: 'refused',
        failureCode: 'TARGET_VERSION_MISMATCH',
        failureReason: 'version changed',
      },
    };
    const committedBundleB = makeOpBundle('op-B', 'committed');

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: { ...reactRuntime.react, useId: () => `gov-r18-02-${order}`, Fragment: 'Fragment' },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': { ModalShell: () => null },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation,
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
          refused: 'refused',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: async () => {
          listCallCount += 1;
          return { approvals: listCallCount === 1 ? [approvalA, approvalB] : [] };
        },
        decideGovernanceApproval: (id: string) =>
          new Promise<GovernanceOperationBundleDto>((resolve) => {
            if (id === 'appr-A') resolveA = resolve;
            else resolveB = resolve;
          }),
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    await harness.flush();

    const getRowApproveBtn = (opId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row, `Row ${opId} should exist`);
      const btn = findVNodes(
        row,
        (n) => n.props?.['data-testid'] === 'governance-approve-btn'
      )[0];
      assert.ok(btn, `Approve button for ${opId} should exist`);
      return btn;
    };

    (getRowApproveBtn('op-A').props!.onClick as () => void)();
    await harness.flush();
    (getRowApproveBtn('op-B').props!.onClick as () => void)();
    await harness.flush();

    if (order === 'B_first') {
      resolveB(committedBundleB);
      await harness.flush();
      resolveA(refusedBundleA);
      await harness.flush();
    } else {
      resolveA(refusedBundleA);
      await harness.flush();
      resolveB(committedBundleB);
      await harness.flush();
    }

    const committedNotice = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(committedNotice, `committed notice should remain visible (${order})`);
    assert.match(extractText(committedNotice), /committed \/ op: op-B/);

    const refusedNotice = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-refused-notice-op-A'
    )[0];
    assert.ok(refusedNotice, `refused notice for op-A should remain visible (${order})`);
    assert.match(extractText(refusedNotice), /TARGET_VERSION_MISMATCH/);

    harness.unmount();
  }

  // R19-01: Concurrent approvals where A fails with HTTP 409 (APPROVAL_EXPIRED / VERSION_CONFLICT)
  // and B commits => BOTH B's committed notice AND A's per-op conflict alert remain visible,
  // finalized (never stuck on 再読み込みしています), and cleared on auth purge.
  for (const conflictCode of ['APPROVAL_EXPIRED', 'VERSION_CONFLICT'] as const) {
    for (const order of ['B_first', 'A_first'] as const) {
      const reactRuntime = createMockReact();
      let listCallCount = 0;
      let purgeCallback: (() => void) | null = null;
      const approvalA = makeApproval('appr-A', 'op-A');
      const approvalB = makeApproval('appr-B', 'op-B');
      let rejectA!: (err: unknown) => void;
      let resolveB!: (bundle: GovernanceOperationBundleDto) => void;
      const committedBundleB = makeOpBundle('op-B', 'committed');

      const mod = loadTsxModuleWithMocks<
        typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
      >(componentPath, {
        react: {
          ...reactRuntime.react,
          useId: () => `gov-r19-01-${conflictCode}-${order}`,
          Fragment: 'Fragment',
        },
        'react/jsx-runtime': {
          jsx: jsxFactory,
          jsxs: jsxFactory,
          Fragment: 'Fragment',
        },
        'lucide-react': new Proxy({}, { get: () => noopIcon }),
        '@/components/ModalShell': { ModalShell: () => null },
        '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
        '@/lib/files-api': {
          ApiClientError,
          registerAuthPurgeHook: (cb: () => void) => {
            purgeCallback = cb;
            return () => {
              if (purgeCallback === cb) purgeCallback = null;
            };
          },
          cancelGovernanceOperation,
          formatGovernanceConflictNotice,
          formatGovernanceDecideError,
          formatGovernanceDecisionSummary,
          getGovernanceOperation,
          runGovernanceConflictReload,
          GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
          GOVERNANCE_OPERATION_STATUS_LABELS: {
            pending_approval: '承認待ち',
            committed: 'committed',
          },
          GOVERNANCE_PURPOSE_LABELS: {},
          GOVERNANCE_TRIGGER_LABELS: {},
          listGovernanceRules: async () => ({ rules: [] }),
          listGovernanceWorkflows: async () => ({ workflows: [] }),
          listGovernanceApprovals: async () => {
            listCallCount += 1;
            return { approvals: listCallCount === 1 ? [approvalA, approvalB] : [] };
          },
          decideGovernanceApproval: (id: string) =>
            new Promise<GovernanceOperationBundleDto>((resolve, reject) => {
              if (id === 'appr-A') rejectA = reject;
              else resolveB = resolve;
            }),
        },
      });
      const harness = mountHook(
        () =>
          mod.AdminGovernanceApprovalsSection({
            user: adminUser as unknown as Parameters<
              typeof mod.AdminGovernanceApprovalsSection
            >[0]['user'],
          }),
        undefined,
        reactRuntime
      );
      await harness.flush();

      const getRowApproveBtn = (opId: string) => {
        const row = findVNodes(
          harness.current,
          (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
        )[0];
        assert.ok(row, `Row ${opId} should exist`);
        const btn = findVNodes(
          row,
          (n) => n.props?.['data-testid'] === 'governance-approve-btn'
        )[0];
        assert.ok(btn, `Approve button for ${opId} should exist`);
        return btn;
      };

      (getRowApproveBtn('op-A').props!.onClick as () => void)();
      await harness.flush();
      (getRowApproveBtn('op-B').props!.onClick as () => void)();
      await harness.flush();

      if (order === 'B_first') {
        resolveB(committedBundleB);
        await harness.flush();
        rejectA(new ApiClientError(409, 'conflict', conflictCode));
        await harness.flush();
      } else {
        rejectA(new ApiClientError(409, 'conflict', conflictCode));
        await harness.flush();
        resolveB(committedBundleB);
        await harness.flush();
      }

      const committedNotice = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === 'governance-decision-notice'
      )[0];
      assert.ok(
        committedNotice,
        `committed notice should remain visible (${conflictCode}/${order})`
      );
      assert.match(extractText(committedNotice), /committed \/ op: op-B/);

      const conflictNotice = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === 'governance-conflict-notice-op-A'
      )[0];
      assert.ok(
        conflictNotice,
        `conflict notice for op-A should remain visible (${conflictCode}/${order})`
      );
      const conflictText = extractText(conflictNotice);
      assert.match(conflictText, /op-A/);
      assert.match(conflictText, new RegExp(conflictCode));
      assert.doesNotMatch(conflictText, /再読み込みしています/);

      // Auth purge MUST clear conflictNotices
      assert.ok(purgeCallback);
      (purgeCallback as () => void)();
      await harness.flush();
      assert.equal(
        findVNodes(
          harness.current,
          (n) => n.props?.['data-testid'] === 'governance-conflict-notice-op-A'
        ).length,
        0
      );

      harness.unmount();
    }
  }

  // R20-01 Scenario 1: A hits 409/400 FIRST while owning decisionNotice -> A's list GET #2 pending
  // -> B starts & commits (GET #3 resolves) -> A's GET #2 resolves (superseded/aborted)
  // => BOTH B's committed notice AND A's finalized conflict notice remain visible!
  for (const errCase of [
    { status: 409, code: 'APPROVAL_EXPIRED' },
    { status: 409, code: 'VERSION_CONFLICT' },
    { status: 400, code: 'EXPECTED_VERSION_REQUIRED' },
  ] as const) {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');
    let rejectA!: (err: unknown) => void;
    let resolveB!: (bundle: GovernanceOperationBundleDto) => void;

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: {
        ...reactRuntime.react,
        useId: () => `gov-r20-01-s1-${errCase.code}`,
        Fragment: 'Fragment',
      },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': { ModalShell: () => null },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation,
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: (id: string) =>
          new Promise<GovernanceOperationBundleDto>((resolve, reject) => {
            if (id === 'appr-A') rejectA = reject;
            else resolveB = resolve;
          }),
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const getRowApproveBtn = (opId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row, `Row ${opId} should exist`);
      return findVNodes(
        row,
        (n) => n.props?.['data-testid'] === 'governance-approve-btn'
      )[0]!;
    };

    // Start A and reject A -> GET #2 pending, reloading notice owned by A
    (getRowApproveBtn('op-A').props!.onClick as () => void)();
    await harness.flush();
    rejectA(new ApiClientError(errCase.status, 'conflict', errCase.code));
    await harness.flush();
    assert.equal(listDeferreds.length, 2);

    // Start B and commit B -> GET #3 launched & resolved
    (getRowApproveBtn('op-B').props!.onClick as () => void)();
    await harness.flush();
    resolveB(makeOpBundle('op-B', 'committed'));
    await harness.flush();
    assert.equal(listDeferreds.length, 3);
    listDeferreds[2]!.resolve({ approvals: [] });
    await harness.flush();

    // Now A's pending GET #2 settles as superseded/aborted
    listDeferreds[1]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const committedNotice = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(committedNotice, `B committed notice missing (${errCase.code})`);
    assert.match(extractText(committedNotice), /committed \/ op: op-B/);

    const conflictNoticeA = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-conflict-notice-op-A'
    )[0];
    assert.ok(conflictNoticeA, `A conflict notice missing (${errCase.code})`);
    const textA = extractText(conflictNoticeA);
    assert.match(textA, /op-A/);
    assert.match(textA, new RegExp(errCase.code));
    assert.doesNotMatch(textA, /再読み込みしています/);

    harness.unmount();
  }

  // R20-01 Scenario 2: A & B both started -> B hits 409 FIRST -> A commits & supersedes B's GET
  // => BOTH A's committed notice AND B's finalized conflict notice remain visible!
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');
    let resolveA!: (bundle: GovernanceOperationBundleDto) => void;
    let rejectB!: (err: unknown) => void;

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: {
        ...reactRuntime.react,
        useId: () => 'gov-r20-01-s2',
        Fragment: 'Fragment',
      },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': { ModalShell: () => null },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation,
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation,
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: (id: string) =>
          new Promise<GovernanceOperationBundleDto>((resolve, reject) => {
            if (id === 'appr-A') resolveA = resolve;
            else rejectB = reject;
          }),
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const getRowApproveBtn = (opId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row);
      return findVNodes(
        row,
        (n) => n.props?.['data-testid'] === 'governance-approve-btn'
      )[0]!;
    };

    (getRowApproveBtn('op-A').props!.onClick as () => void)();
    await harness.flush();
    (getRowApproveBtn('op-B').props!.onClick as () => void)();
    await harness.flush();

    // B hits 409 FIRST -> owns reloading spinner in decisionNotice, GET #2 pending
    rejectB(new ApiClientError(409, 'conflict', 'VERSION_CONFLICT'));
    await harness.flush();
    assert.equal(listDeferreds.length, 2);

    // A commits -> overwrites reloading spinner with committed notice, GET #3 supersedes GET #2
    resolveA(makeOpBundle('op-A', 'committed'));
    await harness.flush();
    assert.equal(listDeferreds.length, 3);
    listDeferreds[2]!.resolve({ approvals: [] });
    await harness.flush();
    listDeferreds[1]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const committedNotice = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(committedNotice, 'A committed notice must remain visible');
    assert.match(extractText(committedNotice), /committed \/ op: op-A/);

    const conflictNoticeB = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-conflict-notice-op-B'
    )[0];
    assert.ok(conflictNoticeB, 'B conflict notice must remain visible');
    const textB = extractText(conflictNoticeB);
    assert.match(textB, /op-B/);
    assert.match(textB, /VERSION_CONFLICT/);
    assert.doesNotMatch(textB, /再読み込みしています/);

    harness.unmount();
  }

  // R20-01 Scenario 3: handleCancelOperation hits 409 -> close detail -> approve B commits
  // => BOTH B's committed notice AND A's finalized conflict notice remain visible!
  {
    const reactRuntime = createMockReact();
    const listDeferreds: Array<{
      resolve: (res: { approvals: ReturnType<typeof makeApproval>[] }) => void;
    }> = [];
    const approvalA = makeApproval('appr-A', 'op-A');
    const approvalB = makeApproval('appr-B', 'op-B');
    let rejectCancelA!: (err: unknown) => void;
    let resolveB!: (bundle: GovernanceOperationBundleDto) => void;

    const mod = loadTsxModuleWithMocks<
      typeof import('../src/components/admin/AdminGovernanceApprovalsSection')
    >(componentPath, {
      react: {
        ...reactRuntime.react,
        useId: () => 'gov-r20-01-cancel',
        Fragment: 'Fragment',
      },
      'react/jsx-runtime': {
        jsx: jsxFactory,
        jsxs: jsxFactory,
        Fragment: 'Fragment',
      },
      'lucide-react': new Proxy({}, { get: () => noopIcon }),
      '@/components/ModalShell': {
        ModalShell: (props: Record<string, unknown>) => ({
          type: 'ModalShell',
          props,
        }),
      },
      '@/lib/formatters': { formatAuditDateTime: (v: string) => v },
      '@/lib/files-api': {
        ApiClientError,
        registerAuthPurgeHook: () => () => undefined,
        cancelGovernanceOperation: () =>
          new Promise<GovernanceOperationBundleDto>((_res, reject) => {
            rejectCancelA = reject;
          }),
        formatGovernanceConflictNotice,
        formatGovernanceDecideError,
        formatGovernanceDecisionSummary,
        getGovernanceOperation: async (opId: string) =>
          makeOpBundle(opId, 'pending_approval'),
        runGovernanceConflictReload,
        GOVERNANCE_APPROVAL_STATUS_LABELS: { pending: '承認待ち' },
        GOVERNANCE_OPERATION_STATUS_LABELS: {
          pending_approval: '承認待ち',
          committed: 'committed',
        },
        GOVERNANCE_PURPOSE_LABELS: {},
        GOVERNANCE_TRIGGER_LABELS: {},
        listGovernanceRules: async () => ({ rules: [] }),
        listGovernanceWorkflows: async () => ({ workflows: [] }),
        listGovernanceApprovals: () =>
          new Promise((resolve) => {
            listDeferreds.push({ resolve });
          }),
        decideGovernanceApproval: () =>
          new Promise<GovernanceOperationBundleDto>((resolve) => {
            resolveB = resolve;
          }),
      },
    });
    const harness = mountHook(
      () =>
        mod.AdminGovernanceApprovalsSection({
          user: adminUser as unknown as Parameters<
            typeof mod.AdminGovernanceApprovalsSection
          >[0]['user'],
        }),
      undefined,
      reactRuntime
    );
    listDeferreds[0]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const getRowBtn = (opId: string, testId: string) => {
      const row = findVNodes(
        harness.current,
        (n) => n.props?.['data-testid'] === `governance-approval-row-${opId}`
      )[0];
      assert.ok(row);
      return findVNodes(row, (n) => n.props?.['data-testid'] === testId)[0]!;
    };

    // Open detail for A and click cancel -> 409 OPERATION_ALREADY_TERMINAL -> GET #2 pending
    (getRowBtn('op-A', 'governance-inspect-btn').props!.onClick as () => void)();
    await harness.flush();
    const cancelBtn = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-detail-cancel-btn'
    )[0]!;
    (cancelBtn.props!.onClick as () => void)();
    await harness.flush();
    rejectCancelA(
      new ApiClientError(409, 'terminal', 'OPERATION_ALREADY_TERMINAL')
    );
    await harness.flush();
    assert.equal(listDeferreds.length, 2);

    // Close detail modal, then approve B -> commits & launches GET #3
    const modalNode = findVNodes(
      harness.current,
      (n) => n.props?.label === 'ガバナンス操作詳細'
    )[0]!;
    (modalNode.props!.onClose as () => void)();
    await harness.flush();
    (getRowBtn('op-B', 'governance-approve-btn').props!.onClick as () => void)();
    await harness.flush();
    resolveB(makeOpBundle('op-B', 'committed'));
    await harness.flush();
    assert.equal(listDeferreds.length, 3);
    listDeferreds[2]!.resolve({ approvals: [] });
    await harness.flush();
    listDeferreds[1]!.resolve({ approvals: [approvalA, approvalB] });
    await harness.flush();

    const committedNotice = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-decision-notice'
    )[0];
    assert.ok(committedNotice);
    assert.match(extractText(committedNotice), /committed \/ op: op-B/);

    const conflictNoticeA = findVNodes(
      harness.current,
      (n) => n.props?.['data-testid'] === 'governance-conflict-notice-op-A'
    )[0];
    assert.ok(conflictNoticeA);
    const textA = extractText(conflictNoticeA);
    assert.match(textA, /op-A/);
    assert.match(textA, /OPERATION_ALREADY_TERMINAL/);
    assert.doesNotMatch(textA, /再読み込みしています/);

    harness.unmount();
  }
});
