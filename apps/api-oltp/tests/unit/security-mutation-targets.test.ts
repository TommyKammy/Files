import path from 'node:path';
import os from 'node:os';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS,
  applyAuditedEquivalentExclusions,
  applyEditsToSource,
  classifyMutationFailure,
  discoverSecurityMutationTargets,
  discoverSecurityMutationTargetsFromFiles,
  groupDoubleDefenseTargets,
  inspectSecurityMutationTargetsFromFiles,
  transpileTsToJs,
  transpileValidCheck,
} from '../../scripts/lib/security-mutation-targets.mjs';
import {
  buildDiscoveryDiagnosticPayload,
  createProcessManager,
} from '../../scripts/verify-security-mutations.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, '../../src');

describe('security-mutation-targets AST discovery (Issue #51 / C-12d)', () => {
  it('automatically discovers new audit writes, authz checks, and worker/CLI stop guards without hardcoded lists', () => {
    const syntheticFiles = [
      {
        relPath: 'repositories/new-feature-repository.ts',
        sourceText: `
          import { recordAuditLog } from '../outbox/outbox-service.js';
          export async function runNewFeature(tx: any, user: any) {
            if (!can(user.caps, 'item.delete')) {
              throw new Error('FORBIDDEN');
            }
            await recordAuditLog(tx, { action: 'feature.executed', targetId: 'x' });
          }
        `,
      },
      {
        relPath: 'outbox/new-job-worker.ts',
        sourceText: `
          export async function processJobs(jobs: any[], aborted: boolean, optionalCfg: string | null) {
            if (!optionalCfg) {
              return null;
            }
            for (const job of jobs) {
              if (aborted) {
                break;
              }
              if (!job.tenantId) {
                continue;
              }
            }
          }
        `,
      },
    ];

    const discovered = discoverSecurityMutationTargetsFromFiles(syntheticFiles);
    expect(discovered.some((t) => t.category === 'audit' && t.description.includes('feature.executed'))).toBe(true);
    expect(discovered.some((t) => t.category === 'authz' && t.enclosingFn === 'runNewFeature')).toBe(true);
    expect(
      discovered.filter((t) => t.category === 'worker_cli_guard' && t.relPath === 'outbox/new-job-worker.ts')
    ).toHaveLength(3);
  });

  it('auto-detects pure audit helpers and mutates callers, while mutating inner recordAuditLog for Response-returning helpers', () => {
    const syntheticFiles = [
      {
        relPath: 'routes/sample.ts',
        sourceText: `
          async function recordPureAudit(tx: any, action: string) {
            await recordAuditLog(tx, { action });
          }
          async function recordDenialAndRespond(tx: any) {
            await recordAuditLog(tx, { action: 'sample.denied' });
            return new Response('denied', { status: 403 });
          }
          export async function handleOk(tx: any) {
            await recordPureAudit(tx, 'sample.ok');
          }
          export async function handleDeny(tx: any) {
            return recordDenialAndRespond(tx);
          }
        `,
      },
    ];
    const discovered = discoverSecurityMutationTargetsFromFiles(syntheticFiles);
    const audits = discovered.filter((t) => t.category === 'audit');
    expect(audits.some((t) => t.enclosingFn === 'handleOk' && t.description.includes('recordPureAudit'))).toBe(true);
    expect(audits.some((t) => t.enclosingFn === 'recordDenialAndRespond' && t.description.includes('recordAuditLog'))).toBe(true);
    expect(audits.some((t) => t.enclosingFn === 'handleDeny')).toBe(false);
  });

  it('combines double-defense pairs cleanly without dropping unmatched targets', () => {
    const targets = [
      {
        id: 't1',
        category: 'authz' as const,
        relPath: 'a.ts',
        line: 10,
        enclosingFn: 'fnA',
        description: 'guard 1',
        snippet: 'x',
        edits: [{ relPath: 'a.ts', start: 0, end: 1, replacement: 'false' }],
      },
      {
        id: 't2',
        category: 'authz' as const,
        relPath: 'a.ts',
        line: 20,
        enclosingFn: 'fnA',
        description: 'guard 2',
        snippet: 'y',
        edits: [{ relPath: 'a.ts', start: 10, end: 11, replacement: 'false' }],
      },
      {
        id: 't3',
        category: 'audit' as const,
        relPath: 'b.ts',
        line: 5,
        enclosingFn: 'fnB',
        description: 'audit 1',
        snippet: 'z',
        edits: [{ relPath: 'b.ts', start: 0, end: 5, replacement: 'undefined' }],
      },
    ];
    const grouped = groupDoubleDefenseTargets(targets, [
      { id: 'pair-a', reason: 'same invariant', match: (t) => t.relPath === 'a.ts' },
    ]);
    expect(grouped).toHaveLength(2);
    expect(grouped[0]!.edits).toHaveLength(2);
    expect(grouped[1]!.id).toBe('t3');
  });

  it('discovers upload commit, share grant/update/revoke, authz gates, and worker/CLI guards in live api-oltp src and produces syntactically valid mutated TS', () => {
    const targets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    expect(targets.some((t) => t.category === 'audit' && t.description.includes('sync.upload.committed'))).toBe(true);
    expect(targets.some((t) => t.category === 'audit' && t.relPath === 'repositories/permission-repository.ts' && t.description.includes('permission.updated'))).toBe(true);
    expect(targets.some((t) => t.category === 'audit' && t.relPath === 'repositories/permission-repository.ts' && t.description.includes('permission.revoked'))).toBe(true);
    expect(targets.some((t) => t.category === 'authz' && t.relPath === 'web-bff-routes.ts')).toBe(true);
    expect(targets.some((t) => t.category === 'worker_cli_guard' && t.relPath === 'server.ts')).toBe(true);
    expect(targets.some((t) => t.category === 'worker_cli_guard' && t.relPath === 'mcp/config.ts')).toBe(true);

    // Every single discovered mutation must transpile cleanly without syntax errors
    const cache = new Map();
    const broken = [];
    for (const target of targets) {
      const byFile = new Map();
      for (const edit of target.edits) {
        if (!byFile.has(edit.relPath)) byFile.set(edit.relPath, []);
        byFile.get(edit.relPath).push(edit);
      }
      for (const [relPath, edits] of byFile.entries()) {
        if (!cache.has(relPath)) {
          cache.set(relPath, fs.readFileSync(path.join(SRC_ROOT, relPath), 'utf8'));
        }
        const mutated = applyEditsToSource(cache.get(relPath), edits);
        const check = transpileValidCheck(relPath, mutated);
        if (!check.ok) {
          broken.push({ id: target.id, relPath, msg: check.errors[0]?.messageText });
        }
      }
    }
    expect(broken).toEqual([]);
  }, 120_000);

  it('P1-01: transpileTsToJs emits pure ESM (no CommonJS exports/require) for MCP source modules', () => {
    for (const rel of ['mcp/config.ts', 'mcp/server.ts', 'mcp/http-client.ts', 'mcp/stdio-server.ts']) {
      const src = fs.readFileSync(path.join(SRC_ROOT, rel), 'utf8');
      const js = transpileTsToJs(rel, src);
      expect(js).not.toMatch(/\bObject\.defineProperty\(exports\b/);
      expect(js).not.toMatch(/\bexports\./);
      expect(js).not.toMatch(/\brequire\(/);
    }
  });

  it('P1-02: classifyMutationFailure defaults unknown/infra/mixed errors to error and separates timeout from killed', () => {
    expect(classifyMutationFailure({ stdout: 'role files_app already exists' }).status).toBe('error');
    expect(classifyMutationFailure({ stderr: 'spawn vitest ENOENT' }).status).toBe('error');
    expect(classifyMutationFailure({ stderr: 'socket hang up' }).status).toBe('error');
    expect(
      classifyMutationFailure({
        stdout: 'AssertionError: expected 1 to be 2',
        stderr: 'connect ECONNREFUSED 127.0.0.1:5432',
      }).status
    ).toBe('error');
    expect(classifyMutationFailure({ stdout: '', stderr: '' }).status).toBe('error');
    expect(
      classifyMutationFailure({
        vitestJson: { testResults: [{ name: 'x.test.ts', status: 'failed', assertionResults: [] }] },
      })
    ).toMatchObject({ status: 'error', detail: 'suite_load_error' });

    expect(classifyMutationFailure({ timedOut: true }).status).toBe('timeout');
    expect(classifyMutationFailure({ stdout: 'Test timed out in 30000ms' }).status).toBe('timeout');
    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'x.test.ts',
              status: 'failed',
              assertionResults: [
                { fullName: 'suite > case', status: 'failed', failureMessages: ['Test timed out in 30000ms'] },
              ],
            },
          ],
        },
      }).status
    ).toBe('timeout');

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'x.test.ts',
              status: 'failed',
              assertionResults: [
                { fullName: 'suite > detects missing audit', status: 'failed', failureMessages: ['AssertionError: expected 0 to equal 1'] },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'killed', killedBy: 'suite > detects missing audit' });
  });

  it('P1-03: distinguishes happy-path continue from denial-push continue and discovers worker-only/dead_letter guards', () => {
    const syntheticFiles = [
      {
        relPath: 'outbox/batch-worker.ts',
        sourceText: `
          import { runWorkerOnlyHelper } from '../repositories/worker-only-repo.js';
          export function runBatch(items: any[], result: Record<string, string>, reasons: string[]) {
            for (const item of items) {
              if (item.cached) {
                result[item.id] = 'ok';
                continue;
              }
              if (!item.allowed) {
                reasons.push('denied');
                continue;
              }
              if (item.badSnapshot) {
                return 'dead_letter';
              }
            }
            return runWorkerOnlyHelper(items);
          }
        `,
      },
      {
        relPath: 'repositories/worker-only-repo.ts',
        sourceText: `
          export function runWorkerOnlyHelper(items: any[]) {
            for (const item of items) {
              if (item.quarantined) {
                return { status: 'skipped' };
              }
            }
            return { status: 'done' };
          }
        `,
      },
    ];
    const targets = discoverSecurityMutationTargetsFromFiles(syntheticFiles);
    const workerGuards = targets.filter((t) => t.category === 'worker_cli_guard');
    expect(workerGuards.some((t) => t.relPath === 'outbox/batch-worker.ts' && t.snippet.includes('cached'))).toBe(false);
    expect(workerGuards.some((t) => t.relPath === 'outbox/batch-worker.ts' && t.snippet.includes('!item.allowed'))).toBe(true);
    expect(workerGuards.some((t) => t.relPath === 'outbox/batch-worker.ts' && t.snippet.includes('badSnapshot'))).toBe(true);
    expect(workerGuards.some((t) => t.relPath === 'repositories/worker-only-repo.ts' && t.enclosingFn === 'runWorkerOnlyHelper')).toBe(true);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    expect(
      liveTargets.some(
        (t) => t.category === 'worker_cli_guard' && t.relPath === 'outbox/outbox-worker.ts' && t.line >= 348 && t.line <= 362
      )
    ).toBe(true);
    expect(
      liveTargets.some(
        (t) => t.category === 'worker_cli_guard' && t.relPath === 'repositories/folder-ai-policy-repository.ts' && t.enclosingFn === 'processAiClassificationJob'
      )
    ).toBe(true);
  });

  it('P1-04: discovers variable-held authz checks, authorizeGovernancePreFlight, role-set checks, and live repo authz gates', () => {
    const syntheticFiles = [
      {
        relPath: 'repositories/sample-authz.ts',
        sourceText: `
          const ADMIN_ROLES = new Set(['sys_admin', 'sec_admin']);
          export async function checkAccess(tx: any, user: any) {
            const allowed = await isFolderInTokenScopeInTx(tx, 'f1');
            if (!allowed) throw new Error('FORBIDDEN');
            const preflight = await authorizeGovernancePreFlight(tx, user);
            if (!preflight.ok) return { status: 403 };
            if (!ADMIN_ROLES.has(user.role)) throw new Error('FORBIDDEN');
            const isAdmin = user.role === 'sys_admin';
            const isRequester = user.id === 'req-1';
            if (!(isAdmin || isRequester)) throw new Error('FORBIDDEN');
          }
        `,
      },
    ];
    const authz = discoverSecurityMutationTargetsFromFiles(syntheticFiles).filter((t) => t.category === 'authz');
    expect(authz.length).toBeGreaterThanOrEqual(4);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/authorization-repository.ts' && t.line >= 590 && t.line <= 615)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/governance-repository.ts' && t.line >= 534 && t.line <= 544)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/draflow-governance-repository.ts' && t.line >= 438 && t.line <= 446)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/draflow-governance-repository.ts' && t.line >= 3415 && t.line <= 3435)).toBe(true);
  });

  it('P2-01: produces audit-only mutations for multi-effect audit+outbox helpers without removing Outbox writes', () => {
    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    const permRepoSrc = fs.readFileSync(path.join(SRC_ROOT, 'repositories/permission-repository.ts'), 'utf8');
    const shareTargets = liveTargets.filter(
      (t) =>
        t.category === 'audit' &&
        t.relPath === 'repositories/permission-repository.ts' &&
        (t.description.includes('permission.updated') || t.description.includes('permission.revoked'))
    );
    expect(shareTargets.length).toBeGreaterThanOrEqual(2);
    for (const target of shareTargets) {
      const mutated = applyEditsToSource(permRepoSrc, target.edits);
      expect(mutated).toContain('__mutSkipAudit');
      expect(mutated).toContain('enqueueOutboxEvent(');
      expect(transpileValidCheck('repositories/permission-repository.ts', mutated).ok).toBe(true);
    }
  });

  it('R2-P1-01: classifyMutationFailure rejects unknown errors, empty failureMessages, mixed failures, suite errors, ETIMEDOUT, missing JSON, and signals', () => {
    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.pg.test.ts',
              status: 'failed',
              assertionResults: [
                { fullName: 'a > b', status: 'failed', failureMessages: ['Error: sorry, too many clients already'] },
              ],
            },
          ],
        },
      }).status
    ).toBe('error');

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [{ fullName: 'a > b', status: 'failed', failureMessages: [] }],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'empty_failure_message' });

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > b',
                  status: 'failed',
                  failureMessages: [
                    'AssertionError: expected 1 to be 2',
                    'TypeError: Cannot read properties of undefined (reading fixture)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.pg.test.ts',
              status: 'failed',
              message: 'Error: connect ECONNREFUSED 127.0.0.1:5432',
              assertionResults: [
                { fullName: 'a > b', status: 'failed', failureMessages: ['AssertionError: expected 1 to be 2'] },
              ],
            },
          ],
        },
      }).status
    ).toBe('error');

    expect(classifyMutationFailure({ stderr: 'connect ETIMEDOUT 127.0.0.1:5432' }).status).toBe('error');
    expect(
      classifyMutationFailure({ stderr: 'AssertionError: during bootstrap', vitestJson: null })
    ).toMatchObject({ status: 'error', detail: 'missing_vitest_json' });
    expect(
      classifyMutationFailure({
        signal: 'SIGKILL',
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [{ fullName: 'a > b', status: 'failed', failureMessages: ['AssertionError: expected 1 to be 2'] }],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'process_signal:SIGKILL' });

    // Standalone TypeError in test file (not in mutatedRelPaths) remains error
    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/protocol.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'tests/foo.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'foo > bar',
                  status: 'failed',
                  failureMessages: ['TypeError: Cannot read properties of undefined\n    at tests/foo.test.ts:12:3'],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    // Single TypeError with stack frame inside mutated src file is explicitly attributed as killed
    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/protocol.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'tests/unit/readonly-mcp.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'mcp > rejects null',
                  status: 'failed',
                  failureMessages: [
                    'TypeError: Cannot convert undefined or null to object\n    at hasUnknownKey (/tmp/w0/apps/api-oltp/src/mcp/protocol.ts:520:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'killed', detail: 'mutated_source_runtime_error' });

    // Vitest .rejects.toThrow() assertion failure is recognized as killed
    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'tests/unit/server-startup-guards.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'server > rejects missing URL',
                  status: 'failed',
                  failureMessages: [
                    'Error: promise resolved "undefined" instead of rejecting\n    at Assertion.__VITEST_REJECTS__ (file:///vitest/index.js:1:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'killed', detail: null });
  });

  it('R2-P1-02: discovers cross-file multi-effect audit helpers (SCIM + strict API token denials)', () => {
    const syntheticFiles = [
      {
        relPath: 'repositories/helper.ts',
        sourceText: `
          export async function recordCrossAuditAndOutbox(tx: any, input: { action: string }) {
            await recordAuditLog(tx, { action: input.action });
            await enqueueOutboxEvent(tx, { action: input.action });
          }
        `,
      },
      {
        relPath: 'repositories/caller.ts',
        sourceText: `
          import { recordCrossAuditAndOutbox } from './helper.js';
          export async function doWork(tx: any) {
            await recordCrossAuditAndOutbox(tx, { action: 'cross.event' });
          }
        `,
      },
    ];
    const synAudits = discoverSecurityMutationTargetsFromFiles(syntheticFiles).filter((t) => t.category === 'audit');
    expect(synAudits).toHaveLength(1);
    expect(synAudits[0]!.edits.map((e) => e.relPath).sort()).toEqual([
      'repositories/caller.ts',
      'repositories/helper.ts',
    ]);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    const scimAudits = liveTargets.filter(
      (t) =>
        t.category === 'audit' &&
        t.relPath === 'repositories/scim-repository.ts' &&
        t.description.includes('recordAuthAuditAndOutboxInTx')
    );
    expect(scimAudits.length).toBeGreaterThanOrEqual(8);
    const strictTokenAudits = liveTargets.filter(
      (t) =>
        t.category === 'audit' &&
        t.relPath === 'app.ts' &&
        t.description.includes('recordApiTokenAccessDeniedStrict')
    );
    expect(strictTokenAudits.length).toBeGreaterThanOrEqual(2);
  });

  it('R2-P1-03: traces worker-only functions transitively and discovers missed worker stop branches', () => {
    const syntheticFiles = [
      {
        relPath: 'outbox/entry-worker.ts',
        sourceText: `
          import { stepA } from '../repositories/step-a.js';
          export function run() { return stepA(); }
        `,
      },
      {
        relPath: 'repositories/step-a.ts',
        sourceText: `
          import { stepB } from './step-b.js';
          export function stepA() { return stepB(); }
        `,
      },
      {
        relPath: 'repositories/step-b.ts',
        sourceText: `
          export function stepB(x?: boolean) {
            if (!x) return { status: 'rejected' };
            return { status: 'ok' };
          }
        `,
      },
    ];
    const synGuards = discoverSecurityMutationTargetsFromFiles(syntheticFiles).filter(
      (t) => t.category === 'worker_cli_guard'
    );
    expect(synGuards.some((t) => t.relPath === 'repositories/step-b.ts' && t.enclosingFn === 'stepB')).toBe(true);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    const hasGuard = (rel: string, minLine: number, maxLine: number) =>
      liveTargets.some(
        (t) => t.category === 'worker_cli_guard' && t.relPath === rel && t.line >= minLine && t.line <= maxLine
      );
    expect(hasGuard('outbox/outbox-worker.ts', 289, 295)).toBe(true);
    expect(hasGuard('outbox/outbox-worker.ts', 363, 368)).toBe(true);
    expect(hasGuard('outbox/outbox-worker.ts', 405, 410)).toBe(true);
    expect(hasGuard('outbox/outbox-service.ts', 578, 586)).toBe(true);
    expect(hasGuard('repositories/folder-ai-policy-repository.ts', 1562, 1570)).toBe(true);
    expect(hasGuard('mcp/server.ts', 666, 675)).toBe(true);
  });

  it('R2-P1-04: supports non-exclusive double-defense grouping and splits MCP safety invariants cleanly', () => {
    const liveGrouped = discoverSecurityMutationTargets(SRC_ROOT);
    const groups = new Map(liveGrouped.filter((t) => t.id.startsWith('group:')).map((t) => [t.id, t]));
    expect(groups.get('group:mcp-secret-leak-guards')?.memberIds).toHaveLength(3);
    expect(groups.get('group:mcp-version-list-output-budget-guards')?.memberIds).toHaveLength(2);
    expect(groups.get('group:mcp-file-search-output-budget-guards')?.memberIds).toHaveLength(2);
    expect(groups.get('group:mcp-tools-call-disabled-guard')?.memberIds).toHaveLength(2);
    // tools/list disabled guard (L667) must stay independent from tools/call disabled group
    expect(
      liveGrouped.some(
        (t) => t.category === 'worker_cli_guard' && t.relPath === 'mcp/server.ts' && t.line === 667
      )
    ).toBe(true);
  });

  it('R2-P1-05: scopes authz variables per function and discovers effectiveRole & checkGovernanceAdminInTx callers', () => {
    const syntheticFiles = [
      {
        relPath: 'repositories/scoped-authz.ts',
        sourceText: `
          export function fnA(tx: any) {
            const allowed = isFolderInTokenScopeInTx(tx, 'f1');
            if (!allowed) throw new Error('FORBIDDEN');
          }
          export function fnB(allowed: boolean) {
            if (!allowed) throw new Error('NOT_AUTHZ');
          }
        `,
      },
    ];
    const synAuthz = discoverSecurityMutationTargetsFromFiles(syntheticFiles).filter((t) => t.category === 'authz');
    expect(synAuthz.some((t) => t.enclosingFn === 'fnA')).toBe(true);
    expect(synAuthz.some((t) => t.enclosingFn === 'fnB')).toBe(false);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    const hasAuthz = (rel: string, minLine: number, maxLine: number) =>
      liveTargets.some((t) => t.category === 'authz' && t.relPath === rel && t.line >= minLine && t.line <= maxLine);
    expect(hasAuthz('app.ts', 3665, 3685)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 2970, 2990)).toBe(true);
    for (const line of [648, 791, 2544, 3474, 3502, 3537]) {
      expect(hasAuthz('repositories/draflow-governance-repository.ts', line - 1, line + 1)).toBe(true);
    }
  });

  it('R3-P1-01: rejects unknown suite.message, non-origin caller stack frames, cross-test mixed failures, and requiredKilledBy mismatch', () => {
    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              message: 'Unexpected teardown failure',
              assertionResults: [
                { fullName: 'a > b', status: 'failed', failureMessages: ['AssertionError: expected 1 to be 2'] },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'suite_error' });

    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/protocol.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > b',
                  status: 'failed',
                  failureMessages: [
                    'TypeError: fixture crash\n    at helper (/tmp/tests/fixture.ts:10:2)\n    at run (/tmp/src/mcp/protocol.ts:520:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/protocol.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > b',
                  status: 'failed',
                  failureMessages: [
                    'Error: driver failure\n    at Client.query (/tmp/node_modules/pg/lib/client.js:10:2)\n    at run (/tmp/src/mcp/protocol.ts:520:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/protocol.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                { fullName: 'a > pass-assertion', status: 'failed', failureMessages: ['AssertionError: expected 1 to be 2'] },
                { fullName: 'a > fixture-crash', status: 'failed', failureMessages: ['TypeError: bad fixture\n    at helper (/tmp/tests/fixture.ts:1:1)'] },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        requiredKilledBy: /MCP guard: enforces list_file_versions maxOutputBytes pre-audit/,
        vitestJson: {
          testResults: [
            {
              name: 'tests/unit/readonly-mcp.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'unrelated envelope test',
                  status: 'failed',
                  failureMessages: ['AssertionError: expected 200 to be 400'],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'survived', detail: 'required_test_passed' });
  });

  it('R3-P1-02..05: discovers missed worker stops, MCP requiredKilledBy groups, governance authz/shadowing, and aliased/namespace/multi-audit helpers', () => {
    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    const hasCatLine = (cat: string, rel: string, minLine: number, maxLine: number) =>
      liveTargets.some(
        (t) => t.category === cat && t.relPath === rel && t.line >= minLine && t.line <= maxLine
      );

    // R3-P1-02
    expect(hasCatLine('worker_cli_guard', 'outbox/outbox-service.ts', 504, 510)).toBe(true);
    expect(hasCatLine('worker_cli_guard', 'outbox/cas-gc-worker.ts', 195, 199)).toBe(true);
    expect(hasCatLine('worker_cli_guard', 'outbox/outbox-worker.ts', 123, 127)).toBe(true);
    expect(hasCatLine('worker_cli_guard', 'mcp/server.ts', 291, 305)).toBe(true);
    expect(hasCatLine('worker_cli_guard', 'mcp/server.ts', 354, 361)).toBe(true);
    expect(hasCatLine('worker_cli_guard', 'mcp/http-client.ts', 474, 490)).toBe(true);

    // R3-P1-03
    const grouped = discoverSecurityMutationTargets(SRC_ROOT);
    for (const gid of [
      'group:mcp-secret-leak-guards',
      'group:mcp-version-list-output-budget-guards',
      'group:mcp-file-search-output-budget-guards',
      'group:mcp-tools-call-disabled-guard',
    ]) {
      const g = grouped.find((t) => t.id === gid);
      expect(g?.requiredKilledBy).toBeInstanceOf(RegExp);
    }

    // R3-P1-04: governance authz gates
    for (const line of [1210, 1220, 1257, 1899]) {
      expect(hasCatLine('authz', 'repositories/draflow-governance-repository.ts', line - 2, line + 2)).toBe(true);
    }

    // R3-P1-04: parameter and inner-block shadowing negative tests
    const shadowTargets = discoverSecurityMutationTargetsFromFiles([
      {
        relPath: 'repositories/shadow.ts',
        sourceText: `
          export function outer(tx: any) {
            const admin = checkGovernanceAdminInTx(tx);
            if (!admin) return { status: 'refused' };
            function inner(admin: boolean) {
              if (!admin) throw new Error('SHADOW_PARAM');
            }
            {
              const admin = Boolean(tx);
              if (!admin) throw new Error('SHADOW_BLOCK');
            }
          }
        `,
      },
    ]).filter((t) => t.category === 'authz');
    expect(shadowTargets).toHaveLength(1);
    expect(shadowTargets[0]!.line).toBe(4);

    // R3-P1-05: aliased named import, namespace import, and multi-audit helper (2 recordAuditLog calls)
    const multiTargets = discoverSecurityMutationTargetsFromFiles([
      {
        relPath: 'repositories/multi-helper.ts',
        sourceText: `
          export async function recordDualAuditAndOutbox(tx: any, input: { action: string }) {
            await recordAuditLog(tx, { action: input.action + '.1' });
            await recordAuditLog(tx, { action: input.action + '.2' });
            await enqueueOutboxEvent(tx, { action: input.action });
          }
        `,
      },
      {
        relPath: 'repositories/aliased-caller.ts',
        sourceText: `
          import { recordDualAuditAndOutbox as recAlias } from './multi-helper.js';
          import * as mh from './multi-helper.js';
          export async function a(tx: any) {
            await recAlias(tx, { action: 'alias.op' });
          }
          export async function b(tx: any) {
            await mh.recordDualAuditAndOutbox(tx, { action: 'ns.op' });
          }
        `,
      },
    ]).filter((t) => t.category === 'audit');
    expect(multiTargets).toHaveLength(4);
  });

  it('R4-P1-01 & P2-02: rejects anonymous-function fixture frames, loose expected text, malformed nested JSON, and ChildProcessSignalError', () => {
    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/server.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > b',
                  status: 'failed',
                  failureMessages: [
                    'TypeError: fixture crash\n    at Object.<anonymous> (/tmp/tests/fixture.ts:12:5)\n    at run (/tmp/src/mcp/server.ts:200:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/config.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > b',
                  status: 'failed',
                  failureMessages: ['Error: expected config to be present\n    at load (/tmp/tests/fixture.ts:4:1)'],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        vitestJson: { testResults: [null as unknown as Record<string, never>] },
      })
    ).toMatchObject({ status: 'error', detail: 'malformed_vitest_json' });

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [{ name: 'a.test.ts', status: 'failed', assertionResults: 'bad' as unknown as [] }],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'malformed_vitest_json' });

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > child',
                  status: 'failed',
                  failureMessages: ['Error: ChildProcessSignalError: stdio exited via signal SIGKILL'],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error' });

    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['outbox/retention-purge-worker.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'tests/pg/version-retention-restore.pg.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'retention worker > null actor',
                  status: 'failed',
                  failureMessages: [
                    "TypeError: Cannot read properties of null (reading 'id')\n    at /tmp/w0/apps/api-oltp/src/outbox/retention-purge-worker.ts:96:25\n    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)",
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'killed', detail: 'mutated_source_runtime_error' });
  });

  it('R4-P1-02: traces class methods, namespace callbacks, and Retraced worker DI without cross-matching HTTP methods', () => {
    const synTargets = discoverSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/runner-worker.ts',
        sourceText: `
          import { Runner } from '../repositories/runner.js';
          import * as checks from '../repositories/checks.js';
          export function run(use: any) {
            use(checks.validate);
            return new Runner().execute();
          }
        `,
      },
      {
        relPath: 'repositories/runner.ts',
        sourceText: `
          export class Runner {
            execute(ok?: boolean) {
              if (!ok) return { status: 'rejected' };
              return { status: 'ok' };
            }
          }
        `,
      },
      {
        relPath: 'repositories/checks.ts',
        sourceText: `
          export function validate(v?: boolean) {
            if (!v) return { status: 'rejected' };
            return { status: 'ok' };
          }
        `,
      },
    ]).filter((t) => t.category === 'worker_cli_guard');
    expect(synTargets.some((t) => t.relPath === 'repositories/runner.ts' && t.enclosingFn === 'execute')).toBe(true);
    expect(synTargets.some((t) => t.relPath === 'repositories/checks.ts' && t.enclosingFn === 'validate')).toBe(true);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    expect(
      liveTargets.some(
        (t) =>
          t.category === 'worker_cli_guard' &&
          t.relPath === 'observability/retraced-publisher.ts' &&
          t.line === 587
      )
    ).toBe(true);
    expect(
      liveTargets.some(
        (t) =>
          t.category === 'worker_cli_guard' &&
          t.relPath === 'observability/retraced-publisher.ts' &&
          t.enclosingFn === 'issueViewerToken'
      )
    ).toBe(false);
    expect(
      liveTargets.some(
        (t) =>
          t.category === 'worker_cli_guard' &&
          t.relPath === 'repositories/api-token-repository.ts' &&
          t.enclosingFn === 'listFileVersions'
      )
    ).toBe(false);
  });

  it('R4-P1-03: tracks block-crossing authz assignments, avoids isAdmin shadowing, and discovers rotateApiToken owner checks', () => {
    const synAuthz = discoverSecurityMutationTargetsFromFiles([
      {
        relPath: 'repositories/block-assign.ts',
        sourceText: `
          export async function approve(tx: any) {
            let approver: any;
            try {
              approver = await checkGovernanceAdminInTx(tx);
            } catch {
              approver = null;
            }
            if (!approver) return { status: 'refused' };
            function inner(isAdmin: boolean) {
              if (!isAdmin) throw new Error('SHADOW_PARAM');
            }
            {
              const isAdmin = Boolean(tx);
              if (!isAdmin) throw new Error('SHADOW_LOCAL');
            }
          }
        `,
      },
    ]).filter((t) => t.category === 'authz');
    expect(synAuthz).toHaveLength(1);
    expect(synAuthz[0]!.line).toBe(9);

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [], exclusions: [] });
    expect(
      liveTargets.some(
        (t) => t.category === 'authz' && t.relPath === 'repositories/api-token-repository.ts' && t.line === 1183
      )
    ).toBe(true);
    expect(
      liveTargets.some(
        (t) => t.category === 'authz' && t.relPath === 'repositories/api-token-repository.ts' && t.line === 1202
      )
    ).toBe(true);
  });

  it('R4-P1-04: resolves aliased/namespace recordAuditLog, re-exported helpers, multi-write pure helpers, and reports unresolved audit calls', () => {
    const { targets, diagnostics } = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `
          export async function recordAuditLog(tx: any, entry: any) { return entry; }
        `,
      },
      {
        relPath: 'repositories/pure-multi.ts',
        sourceText: `
          import { recordAuditLog as writeAudit } from '../outbox/audit-core.js';
          export async function recordPureDualAudit(tx: any, action: string) {
            await writeAudit(tx, { action: action + '.1' });
            await writeAudit(tx, { action: action + '.2' });
          }
        `,
      },
      {
        relPath: 'repositories/reexport.ts',
        sourceText: `
          export { recordPureDualAudit } from './pure-multi.js';
        `,
      },
      {
        relPath: 'repositories/caller.ts',
        sourceText: `
          import { recordAuditLog as logAlias } from '../outbox/audit-core.js';
          import * as auditNs from '../outbox/audit-core.js';
          import { recordPureDualAudit } from './reexport.js';
          export async function run(tx: any) {
            await logAlias(tx, { action: 'a' });
            await auditNs.recordAuditLog(tx, { action: 'b' });
            await recordPureDualAudit(tx, 'c');
          }
        `,
      },
    ]);
    expect(diagnostics).toHaveLength(0);
    const audits = targets.filter((t) => t.category === 'audit');
    expect(audits).toHaveLength(4);

    const unresolvedHelper = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `export async function recordAuditLog(tx: any, e: any) { return e; }`,
      },
      {
        relPath: 'repositories/broken.ts',
        sourceText: `
          export async function run(tx: any) {
            await recordMissingAuditHelper(tx, { action: 'x' });
          }
        `,
      },
    ]);
    expect(unresolvedHelper.diagnostics.length).toBeGreaterThanOrEqual(1);
    expect(unresolvedHelper.diagnostics[0]!.callee).toBe('recordMissingAuditHelper');

    const live = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    expect(live.diagnostics ?? []).toHaveLength(0);
  });

  it('R4-P2-03: blocks new child spawns once waitAndKillAll() begins', async () => {
    let spawnCount = 0;
    const pm = createProcessManager({
      waitTimeoutMs: 200,
      killImpl: () => {},
      spawnImpl: () => {
        spawnCount += 1;
        const ee = new EventEmitter() as EventEmitter & { stdout: EventEmitter; stderr: EventEmitter };
        ee.stdout = new EventEmitter();
        ee.stderr = new EventEmitter();
        setImmediate(() => ee.emit('close', 0, 'SIGTERM'));
        return ee as never;
      },
    });
    const first = pm.runAsync('echo', ['ok']);
    const shuttingDown = pm.waitAndKillAll();
    const afterCleanupStart = await pm.runAsync('echo', ['should-not-spawn']);
    await Promise.all([first, shuttingDown]);
    expect(spawnCount).toBe(1);
    expect(afterCleanupStart.signal).toBe('SIGTERM');
    expect(pm.isShuttingDown()).toBe(true);
  });

  it('R5: fixes space-containing stack paths, multi-line Error:, 6-step authz chain, actor_id, namespace alias/destructuring, ALS multi-write pure helpers, and ChildProcessInfraError', async () => {
    // R5-P1-01: space-containing path + multi-line plain Error
    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/server.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > space',
                  status: 'failed',
                  failureMessages: [
                    'TypeError: fixture crash\n    at helper (/tmp/my project/tests/fixture.ts:12:5)\n    at run (/tmp/my project/src/mcp/server.ts:200:1)',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > multiline',
                  status: 'failed',
                  failureMessages: [
                    'Error: setup failed\nexpected config to be present\n    at /tmp/tests/fixture.ts:1:2',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    // R5-P2-02: ChildProcessInfraError with module load failure + R6-P2-05 Node error codes
    expect(
      classifyMutationFailure({
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > child',
                  status: 'failed',
                  failureMessages: ['Error: ChildProcessInfraError: cursor exited with status 1: ERR_MODULE_NOT_FOUND'],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error' });

    for (const errCode of [
      'ERR_PACKAGE_PATH_NOT_EXPORTED',
      'ERR_IMPORT_ATTRIBUTE_MISSING',
      'ERR_PACKAGE_IMPORT_NOT_DEFINED',
      'ERR_UNKNOWN_FILE_EXTENSION',
    ]) {
      expect(
        classifyMutationFailure({
          vitestJson: {
            testResults: [
              {
                name: 'a.test.ts',
                status: 'failed',
                assertionResults: [
                  {
                    fullName: `a > ${errCode}`,
                    status: 'failed',
                    failureMessages: [`AssertionError: exit status (stderr: Error [${errCode}]: load failed)`],
                  },
                ],
              },
            ],
          },
        })
      ).toMatchObject({ status: 'error', detail: 'infra_error_in_assertion' });
    }

    // R6-P2-04: parenthesized directory names containing parens & spaces
    expect(
      classifyMutationFailure({
        mutatedRelPaths: ['mcp/server.ts'],
        vitestJson: {
          testResults: [
            {
              name: 'a.test.ts',
              status: 'failed',
              assertionResults: [
                {
                  fullName: 'a > paren-path',
                  status: 'failed',
                  failureMessages: [
                    'Error: setup failed\n    at helper (/tmp/my project (copy)/tests/fixture.ts:1:26)\n    at /tmp/my project (copy)/src/mcp/server.ts:1:1',
                  ],
                },
              ],
            },
          ],
        },
      })
    ).toMatchObject({ status: 'error', detail: 'non_assertion_failure' });

    // R5-P1-03: 6-step chained propagation & ArrowFunction exclusion & live actor_id checks
    const chainTargets = discoverSecurityMutationTargetsFromFiles([
      {
        relPath: 'repositories/chain.ts',
        sourceText: `
          export function fn(tx: any) {
            const a1 = checkGovernanceAdminInTx(tx);
            let a2: any; a2 = a1;
            const a3 = a2;
            let a4: any; a4 = a3;
            const a5 = a4;
            let a6: any; a6 = a5;
            if (!a6) throw new Error('FORBIDDEN');
            const fnVal = () => can(tx, 'read');
            if (fnVal.name === '') throw new Error('NOT_AUTHZ_VALUE');
          }
        `,
      },
    ]).filter((t) => t.category === 'authz');
    expect(chainTargets).toHaveLength(1);
    expect(chainTargets[0]!.snippet).toContain('a6');

    const live = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    const hasAuthz = (rel: string, line: number) =>
      live.some((t) => t.category === 'authz' && t.relPath === rel && t.line === line);
    expect(hasAuthz('repositories/sync-repository.ts', 1629)).toBe(true);
    expect(hasAuthz('repositories/sync-repository.ts', 2014)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 4209)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 4212)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 4299)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 4541)).toBe(true);

    // R5-P1-04 & R6-P1-01: namespace alias & destructuring scoped against same-named locals in other functions
    const nsRes = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `
          export async function recordAuditLog(tx: any, e: any) { return e; }
          export async function enqueueOutboxEvent(tx: any, e: any) { return e; }
        `,
      },
      {
        relPath: 'repositories/ns-alias.ts',
        sourceText: `
          import { enqueueOutboxEvent } from '../outbox/audit-core.js';
          import * as audit from '../outbox/audit-core.js';
          const save = audit.recordAuditLog;
          const { recordAuditLog: writeDestructured } = audit;
          export async function run(tx: any) {
            await save(tx, { action: 'a' });
            await writeDestructured(tx, { action: 'b' });
          }
          export function other() {
            const save = audit.enqueueOutboxEvent;
            const writeDestructured = () => undefined;
            return [save, writeDestructured];
          }
        `,
      },
    ]);
    expect(nsRes.diagnostics).toHaveLength(0);
    expect(nsRes.targets.filter((t) => t.category === 'audit')).toHaveLength(2);

    // R7-P2-01: switch CaseBlock and for-of lexical scoping isolate same-named bindings
    const lexicalRes = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `
          export async function recordAuditLog(tx: any, e: any) { return e; }
          export async function enqueueOutboxEvent(tx: any, e: any) { return e; }
        `,
      },
      {
        relPath: 'repositories/lexical-scopes.ts',
        sourceText: `
          import { enqueueOutboxEvent } from '../outbox/audit-core.js';
          import * as audit from '../outbox/audit-core.js';
          const save = audit.recordAuditLog;
          export async function run(tx: any, kind: string, handlers: any[]) {
            await save(tx, { action: 'outer.audit' });
            switch (kind) {
              default:
                const save = audit.enqueueOutboxEvent;
                await save(tx, { action: 'switch.outbox' });
            }
            for (const save of handlers) {
              await save(tx, { action: 'forof.handler' });
            }
          }
        `,
      },
    ]);
    expect(lexicalRes.diagnostics).toHaveLength(0);
    const lexicalAudits = lexicalRes.targets.filter((t) => t.category === 'audit');
    expect(lexicalAudits).toHaveLength(1);
    expect(lexicalAudits[0]!.snippet).toContain('outer.audit');

    // R8-P2-01 & R8-P2-02: type-only params, constructor scope, var hoisting, and shadowed namespace import
    const r8ScopeRes = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `
          export async function recordAuditLog(tx: any, e: any) { return e; }
          export async function enqueueOutboxEvent(tx: any, e: any) { return e; }
        `,
      },
      {
        relPath: 'repositories/r8-scopes.ts',
        sourceText: `
          import { enqueueOutboxEvent } from '../outbox/audit-core.js';
          import * as audit from '../outbox/audit-core.js';
          const save = audit.recordAuditLog;
          export async function run(tx: any, kind: string) {
            type Handler = (save: string) => void;
            interface I { m(save: string): void; }
            class C { constructor(save: string) { void save; } }
            void (null as unknown as Handler);
            void (null as unknown as I);
            void C;
            await save(tx, { action: 'outer.preserved' });
            switch (kind) {
              default:
                var hoisted = audit.recordAuditLog;
            }
            await hoisted(tx, { action: 'hoisted.var' });
            for (const audit of [{ recordAuditLog: enqueueOutboxEvent }]) {
              await audit.recordAuditLog(tx, { action: 'shadowed.direct' });
              const { recordAuditLog: s2 } = audit;
              await s2(tx, { action: 'shadowed.destructured' });
              const s3 = audit.recordAuditLog;
              await s3(tx, { action: 'shadowed.alias' });
            }
          }
        `,
      },
    ]);
    expect(r8ScopeRes.diagnostics).toHaveLength(0);
    const r8Audits = r8ScopeRes.targets.filter((t) => t.category === 'audit');
    expect(r8Audits.map((t) => t.snippet)).toEqual([
      "save(tx, { action: 'outer.preserved' })",
      "hoisted(tx, { action: 'hoisted.var' })",
    ]);

    // R9-P2-01: type-literal parameter shadows namespace import across direct/destructured/alias paths
    const r9TypeLitRes = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `
          export async function recordAuditLog(tx: any, e: any) { return e; }
          export async function enqueueOutboxEvent(tx: any, e: any) { return e; }
        `,
      },
      {
        relPath: 'repositories/r9-typelit.ts',
        sourceText: `
          import { enqueueOutboxEvent } from '../outbox/audit-core.js';
          import * as audit from '../outbox/audit-core.js';
          export async function run(tx: any) {
            await audit.recordAuditLog(tx, { action: 'real.audit' });
            await (async (audit: { recordAuditLog: typeof enqueueOutboxEvent }) => {
              await audit.recordAuditLog(tx, { action: 'shadow.direct' });
              const { recordAuditLog: s2 } = audit;
              await s2(tx, { action: 'shadow.destructured' });
              const s3 = audit.recordAuditLog;
              await s3(tx, { action: 'shadow.alias' });
            })({ recordAuditLog: enqueueOutboxEvent });
          }
        `,
      },
    ]);
    expect(r9TypeLitRes.diagnostics).toHaveLength(0);
    expect(r9TypeLitRes.targets.filter((t) => t.category === 'audit').map((t) => t.snippet)).toEqual([
      "audit.recordAuditLog(tx, { action: 'real.audit' })",
    ]);

    // R9-P2-02: non-shadowing local object / namespace alias must emit unresolved_audit_call (fail-closed)
    const r9DiagObj = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `export async function recordAuditLog(tx: any, e: any) { return e; }`,
      },
      {
        relPath: 'repositories/r9-obj.ts',
        sourceText: `
          import { recordAuditLog } from '../outbox/audit-core.js';
          export async function run(tx: any) {
            const sink = { recordAuditLog };
            await sink.recordAuditLog(tx, { action: 'x' });
          }
        `,
      },
    ]);
    expect(r9DiagObj.diagnostics).toHaveLength(1);
    expect(r9DiagObj.diagnostics[0]!.kind).toBe('unresolved_audit_call');

    const r9DiagAlias = inspectSecurityMutationTargetsFromFiles([
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `export async function recordAuditLog(tx: any, e: any) { return e; }`,
      },
      {
        relPath: 'repositories/r9-alias.ts',
        sourceText: `
          import * as audit from '../outbox/audit-core.js';
          export async function run(tx: any) {
            const sink = audit;
            await sink.recordAuditLog(tx, { action: 'y' });
          }
        `,
      },
    ]);
    expect(r9DiagAlias.diagnostics).toHaveLength(1);
    expect(r9DiagAlias.diagnostics[0]!.kind).toBe('unresolved_audit_call');

    // R6-P2-02 & R6-P2-03: ACTUAL generated ALS code for recognized pure multi-write helper (with await arg!)
    const alsFiles = [
      {
        relPath: 'outbox/audit-core.ts',
        sourceText: `export async function recordAuditLog(tx: string[], e: { action: string }) { await new Promise((r) => setTimeout(r, e.action.endsWith('1') ? 4 : 1)); tx.push(e.action); }`,
      },
      {
        relPath: 'repositories/pure-als.ts',
        sourceText: `
          import { recordAuditLog } from '../outbox/audit-core.js';
          export async function recordDualPureAudit(tx: string[], tag: string) {
            await Promise.all([
              recordAuditLog(tx, { action: tag + '1' }),
              recordAuditLog(tx, { action: tag + '2' }),
            ]);
          }
        `,
      },
      {
        relPath: 'repositories/caller.ts',
        sourceText: `
          import { recordDualPureAudit } from './pure-als.js';
          export async function runBoth(a: string[], b: string[]) {
            await Promise.all([
              recordDualPureAudit(a, await Promise.resolve('A')),
              recordDualPureAudit(b, 'B'),
            ]);
          }
        `,
      },
    ];
    const alsRes = inspectSecurityMutationTargetsFromFiles(alsFiles);
    expect(alsRes.diagnostics).toHaveLength(0);
    const alsAudits = alsRes.targets.filter((t) => t.category === 'audit');
    // 2 callers (A, B) x 2 internal recordAuditLog writes = 4 ALS-isolated mutations
    expect(alsAudits).toHaveLength(4);
    const tmpAlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-als-mut-'));
    try {
      const checkMut = async (target: (typeof alsAudits)[number], expected: string[]) => {
        const byFile = new Map<string, typeof target.edits>();
        for (const e of target.edits) {
          if (!byFile.has(e.relPath)) byFile.set(e.relPath, []);
          byFile.get(e.relPath)!.push(e);
        }
        for (const f of alsFiles) {
          const edits = byFile.get(f.relPath) ?? [];
          const mutTs = edits.length > 0 ? applyEditsToSource(f.sourceText, edits) : f.sourceText;
          expect(transpileValidCheck(f.relPath, mutTs).ok, `${f.relPath} failed transpile for ${target.id}`).toBe(true);
          const js = transpileTsToJs(f.relPath, mutTs);
          const outPath = path.join(tmpAlsDir, f.relPath.replace(/\.ts$/, '.mjs'));
          fs.mkdirSync(path.dirname(outPath), { recursive: true });
          fs.writeFileSync(outPath, js.replace(/\.js'/g, ".mjs'").replace(/\.js"/g, '.mjs"'), 'utf8');
        }
        const mod = await import(`${path.join(tmpAlsDir, 'repositories/caller.mjs')}?t=${Date.now()}-${Math.random()}`);
        const logA: string[] = [];
        const logB: string[] = [];
        await mod.runBoth(logA, logB);
        expect([...logA, ...logB].sort()).toEqual(expected);
      };
      const mutA1 = alsAudits.find((t) => t.description.includes('#1') && t.snippet.includes("'A'"))!;
      const mutB1 = alsAudits.find((t) => t.description.includes('#1') && t.snippet.includes("'B'"))!;
      expect(mutA1).toBeDefined();
      expect(mutB1).toBeDefined();
      await checkMut(mutA1, ['A2', 'B1', 'B2']);
      await checkMut(mutB1, ['A1', 'A2', 'B2']);
    } finally {
      fs.rmSync(tmpAlsDir, { recursive: true, force: true });
    }
  });

  it('Issue #51 PR 3/3: applyAuditedEquivalentExclusions pins exact normalized AST statements (no truncation, no nested/else-if/preceding drift) and fails closed on stale, ambiguous, duplicate, and malformed entries', () => {
    // Deliberately adjacent guards with ZERO padding between them (tests overlapping-window defense)
    const adjacentFiles = [
      {
        relPath: 'repositories/sample.ts',
        sourceText: `
          export async function checkTwice(user: any) {
            if (user.apiToken) {
              throw new Error('FORBIDDEN_ALPHA');
            }
            if (user.apiToken) {
              throw new Error('FORBIDDEN_BETA');
            }
          }
        `,
      },
    ];
    const discovered = discoverSecurityMutationTargetsFromFiles(adjacentFiles);
    const authzDiscovered = discovered.filter((t) => t.category === 'authz');
    expect(authzDiscovered).toHaveLength(2);
    const alphaTarget = authzDiscovered[0]!;
    const betaTarget = authzDiscovered[1]!;

    const betaExactStmt = "if (user.apiToken) { throw new Error('FORBIDDEN_BETA'); }";

    // 1. Stale exclusion (0 matches) -> fail-closed diagnostic
    const stale = applyAuditedEquivalentExclusions(discovered, adjacentFiles, [
      {
        id: 'stale-entry',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: "if (user.apiToken) { throw new Error('FORBIDDEN_NONEXISTENT'); }",
        classification: 'unreachable_defense_in_depth',
        reason: 'stale test',
      },
    ]);
    expect(stale.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(stale.targets.map((t) => t.id)).toEqual([alphaTarget.id, betaTarget.id]);

    // 2. Ambiguous exclusion (>=2 identical statements) -> fail-closed diagnostic
    const identicalFiles = [
      {
        relPath: 'repositories/dup-stmt.ts',
        sourceText: `
          export async function checkIdentical(user: any) {
            if (user.apiToken) {
              throw new Error('FORBIDDEN_SAME');
            }
            if (user.apiToken) {
              throw new Error('FORBIDDEN_SAME');
            }
          }
        `,
      },
    ];
    const identicalDiscovered = discoverSecurityMutationTargetsFromFiles(identicalFiles);
    const ambiguous = applyAuditedEquivalentExclusions(identicalDiscovered, identicalFiles, [
      {
        id: 'ambig-entry',
        category: 'authz',
        relPath: 'repositories/dup-stmt.ts',
        enclosingFn: 'checkIdentical',
        fullCondition: 'user.apiToken',
        statementText: "if (user.apiToken) { throw new Error('FORBIDDEN_SAME'); }",
        classification: 'unreachable_defense_in_depth',
        reason: 'ambiguous without enclosing/preceding pin',
      },
    ]);
    expect(ambiguous.diagnostics.map((d) => d.kind)).toEqual(['ambiguous_audited_exclusion']);
    expect(ambiguous.targets).toHaveLength(2);

    // 3. Duplicate exclusion targeting same site -> fail-closed diagnostic
    const dup = applyAuditedEquivalentExclusions(discovered, adjacentFiles, [
      {
        id: 'dup-1',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'beta only',
      },
      {
        id: 'dup-2',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'duplicate target',
      },
    ]);
    expect(dup.diagnostics.map((d) => d.kind)).toEqual(['duplicate_audited_exclusion']);

    // 4. Malformed exclusion -> fail-closed diagnostic
    const malformed = applyAuditedEquivalentExclusions(discovered, adjacentFiles, [
      {
        id: 'bad-entry',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: '',
        classification: 'unreachable_defense_in_depth',
        reason: '',
      },
    ]);
    expect(malformed.diagnostics.map((d) => d.kind)).toEqual(['malformed_audited_exclusion']);

    // 5. Uniquely pinned adjacent guard removes ONLY betaTarget and retains alphaTarget (exact IDs)
    const unique = applyAuditedEquivalentExclusions(discovered, adjacentFiles, [
      {
        id: 'beta-only',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'beta is defense-in-depth',
      },
    ]);
    expect(unique.diagnostics).toEqual([]);
    expect(unique.excludedTargets.map((e) => e.targetId)).toEqual([betaTarget.id]);
    expect(unique.targets.map((t) => t.id)).toEqual([alphaTarget.id]);

    // 6. Adjacent-sibling drift: if beta's condition drifts while alpha keeps `user.apiToken` right above it,
    //    beta's exclusion MUST fail closed as stale and NEVER swallow alpha.
    const driftedAdjacent = [
      {
        relPath: 'repositories/sample.ts',
        sourceText: `
          export async function checkTwice(user: any) {
            if (user.apiToken) {
              throw new Error('FORBIDDEN_ALPHA');
            }
            if (user.apiToken && user.extraCheck) {
              throw new Error('FORBIDDEN_BETA');
            }
          }
        `,
      },
    ];
    const driftedDiscovered = discoverSecurityMutationTargetsFromFiles(driftedAdjacent);
    const driftedRes = applyAuditedEquivalentExclusions(driftedDiscovered, driftedAdjacent, [
      {
        id: 'beta-only',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'beta is defense-in-depth',
      },
    ]);
    expect(driftedRes.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(driftedRes.excludedTargets).toEqual([]);
    expect(driftedRes.targets).toHaveLength(2);

    // 6b. R2 P2-01 regression: nested `if` inside alpha's statement MUST NOT let beta's exclusion swallow alpha.
    const nestedDrift = [
      {
        relPath: 'repositories/sample.ts',
        sourceText: `
          export async function checkTwice(user: any) {
            if (user.apiToken) {
              if (user.apiToken && user.extraCheck) {
                throw new Error('FORBIDDEN_BETA');
              }
              throw new Error('FORBIDDEN_ALPHA');
            }
          }
        `,
      },
    ];
    const nestedDiscovered = discoverSecurityMutationTargetsFromFiles(nestedDrift);
    const nestedRes = applyAuditedEquivalentExclusions(nestedDiscovered, nestedDrift, [
      {
        id: 'beta-only',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'beta is defense-in-depth',
      },
    ]);
    expect(nestedRes.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(nestedRes.excludedTargets).toEqual([]);
    expect(nestedRes.targets).toHaveLength(2);

    // 6c. R2 P2-01 regression: `else if` branch MUST NOT let beta's exclusion swallow alpha.
    const elseIfDrift = [
      {
        relPath: 'repositories/sample.ts',
        sourceText: `
          export async function checkTwice(user: any) {
            if (user.apiToken) {
              throw new Error('FORBIDDEN_ALPHA');
            } else if (user.apiToken && user.extraCheck) {
              throw new Error('FORBIDDEN_BETA');
            }
          }
        `,
      },
    ];
    const elseIfDiscovered = discoverSecurityMutationTargetsFromFiles(elseIfDrift);
    const elseIfRes = applyAuditedEquivalentExclusions(elseIfDiscovered, elseIfDrift, [
      {
        id: 'beta-only',
        category: 'authz',
        relPath: 'repositories/sample.ts',
        enclosingFn: 'checkTwice',
        fullCondition: 'user.apiToken',
        statementText: betaExactStmt,
        classification: 'unreachable_defense_in_depth',
        reason: 'beta is defense-in-depth',
      },
    ]);
    expect(elseIfRes.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(elseIfRes.excludedTargets).toEqual([]);
    expect(elseIfRes.targets).toHaveLength(2);

    // 7. P1-01 regression: changing ONLY the tail beyond 110 chars of a long condition MUST fail closed as stale.
    const longCondBase =
      "!fileAccess || !fileAccess.exists || fileAccess.deletedAt !== null || fileAccess.accessMode !== 'full' || !can(fileAccess.capabilities, 'item.upload_version')";
    const longFilesOriginal = [
      {
        relPath: 'repositories/long-cond.ts',
        sourceText: `
          export function checkLong(fileAccess: any, can: any, reviewFixtureFlag: boolean) {
            if (${longCondBase}) {
              throw new Error('FORBIDDEN');
            }
          }
        `,
      },
    ];
    const longFilesMutatedTail = [
      {
        relPath: 'repositories/long-cond.ts',
        sourceText: `
          export function checkLong(fileAccess: any, can: any, reviewFixtureFlag: boolean) {
            if (${longCondBase} || reviewFixtureFlag) {
              throw new Error('FORBIDDEN');
            }
          }
        `,
      },
    ];
    const longEx = [
      {
        id: 'long-cond-entry',
        category: 'authz' as const,
        relPath: 'repositories/long-cond.ts',
        enclosingFn: 'checkLong',
        fullCondition: longCondBase,
        statementText: `if (${longCondBase}) { throw new Error('FORBIDDEN'); }`,
        classification: 'unreachable_defense_in_depth' as const,
        reason: 'long condition test',
      },
    ];
    const longOk = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(longFilesOriginal),
      longFilesOriginal,
      longEx
    );
    expect(longOk.diagnostics).toEqual([]);
    expect(longOk.excludedTargets).toHaveLength(1);
    const longDrift = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(longFilesMutatedTail),
      longFilesMutatedTail,
      longEx
    );
    expect(longDrift.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(longDrift.excludedTargets).toEqual([]);

    // 8. R3 P2-01 regression: changing a non-adjacent prerequisite lock contract (`lockUser: true` -> `lockUser: false`)
    //    in version-retention-repository.ts MUST invalidate `liveTokenRow_user_status` with a blocking stale diagnostic.
    const vrSource = fs.readFileSync(
      path.join(SRC_ROOT, 'repositories/version-retention-repository.ts'),
      'utf8'
    );
    const unlockedVrSource = vrSource.replace(
      '{ lockUser: true, lockTenant: true, asOf: postLockNow }',
      '{ lockUser: false, lockTenant: true, asOf: postLockNow }'
    );
    expect(unlockedVrSource).not.toBe(vrSource);
    const vrEntries = [
      { relPath: 'repositories/version-retention-repository.ts', sourceText: unlockedVrSource },
    ];
    const vrExclusions = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'version-retention:verifyAndAuditMcpDelivery:liveTokenRow_user_status'
    );
    expect(vrExclusions).toHaveLength(1);
    const vrDrift = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(vrEntries),
      vrEntries,
      vrExclusions
    );
    expect(vrDrift.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(vrDrift.excludedTargets).toEqual([]);

    // 8b. R3 P2-01 regression: changing cross-file capability definitions in domain/capabilities.ts
    //     MUST invalidate capability-dependent web-bff exclusions with blocking stale diagnostics.
    const capSource = fs.readFileSync(path.join(SRC_ROOT, 'domain/capabilities.ts'), 'utf8');
    const webBffSource = fs.readFileSync(path.join(SRC_ROOT, 'web-bff-routes.ts'), 'utf8');
    const mutatedCapSource = capSource.replace(
      "  'item.upload_new',\n  'item.upload_version',",
      "  'item.upload_version',"
    );
    expect(mutatedCapSource).not.toBe(capSource);
    const capEntries = [
      { relPath: 'domain/capabilities.ts', sourceText: mutatedCapSource },
      { relPath: 'web-bff-routes.ts', sourceText: webBffSource },
    ];
    const capExclusions = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) =>
        e.id === 'web-bff:uploadInit:newFileBranch_itemUploadNew' ||
        e.id === 'web-bff:computeGrantableRolesForCaller:owner_role_guard'
    );
    expect(capExclusions).toHaveLength(2);
    const capDrift = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(capEntries),
      capEntries,
      capExclusions
    );
    expect(capDrift.diagnostics.map((d) => d.kind)).toEqual([
      'stale_audited_exclusion',
      'stale_audited_exclusion',
    ]);
    expect(capDrift.excludedTargets).toEqual([]);

    // 8c. R3 P3-02 regression: token-aware normalization preserves whitespace INSIDE string literals.
    const literalSpaceDrifted = [
      {
        relPath: 'repositories/sample.ts',
        sourceText: `
          export async function checkTwice(user: any) {
            if (user.apiToken) {
              throw new Error('FORBIDDEN_BETA  extra');
            }
          }
        `,
      },
    ];
    const literalSpaceRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(literalSpaceDrifted),
      literalSpaceDrifted,
      [
        {
          id: 'literal-space-check',
          category: 'authz',
          relPath: 'repositories/sample.ts',
          enclosingFn: 'checkTwice',
          fullCondition: 'user.apiToken',
          statementText: "if (user.apiToken) { throw new Error('FORBIDDEN_BETA extra'); }",
          classification: 'unreachable_defense_in_depth',
          reason: 'string literal whitespace must not collapse',
        },
      ]
    );
    expect(literalSpaceRes.diagnostics.map((d) => d.kind)).toEqual(['stale_audited_exclusion']);
    expect(literalSpaceRes.excludedTargets).toEqual([]);

    // 8d. R4 P2-01 regression: omitting EITHER upload-init hierarchy lock (L3027 replay OR L3288 fresh)
    //     individually MUST emit stale_audited_exclusion for that specific exclusion even while the other
    //     two lockTenantFolderHierarchy occurrences in web-bff-routes.ts remain intact.
    const lockLine = 'await lockTenantFolderHierarchy(tx, effectiveUser.tenantId);';
    const firstLockIdx = webBffSource.indexOf(lockLine);
    const secondLockIdx = webBffSource.indexOf(lockLine, firstLockIdx + lockLine.length);
    expect(firstLockIdx).toBeGreaterThan(0);
    expect(secondLockIdx).toBeGreaterThan(firstLockIdx);

    const replayLockEx = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'web-bff:uploadInitReplay:replayPolicyRes_ok'
    );
    const freshLockEx = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'web-bff:uploadInit:folderPolicyRes_ok'
    );
    const bothLockEx = [...replayLockEx, ...freshLockEx];

    const omitReplayLockSrc =
      webBffSource.slice(0, firstLockIdx) + webBffSource.slice(firstLockIdx + lockLine.length);
    const omitReplayEntries = [{ relPath: 'web-bff-routes.ts', sourceText: omitReplayLockSrc }];
    const omitReplayRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(omitReplayEntries),
      omitReplayEntries,
      bothLockEx
    );
    expect(omitReplayRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInitReplay:replayPolicyRes_ok' },
    ]);
    expect(omitReplayRes.excludedTargets.map((e) => e.exclusionId)).toEqual([
      'web-bff:uploadInit:folderPolicyRes_ok',
    ]);

    const omitFreshLockSrc =
      webBffSource.slice(0, secondLockIdx) + webBffSource.slice(secondLockIdx + lockLine.length);
    const omitFreshEntries = [{ relPath: 'web-bff-routes.ts', sourceText: omitFreshLockSrc }];
    const omitFreshRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(omitFreshEntries),
      omitFreshEntries,
      bothLockEx
    );
    expect(omitFreshRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:folderPolicyRes_ok' },
    ]);
    expect(omitFreshRes.excludedTargets.map((e) => e.exclusionId)).toEqual([
      'web-bff:uploadInitReplay:replayPolicyRes_ok',
    ]);

    // 8e. R5 P2-01 counterexample 1: weakening ONLY the `else` branch L3371 capability check to `folder.list`
    //     while leaving the sibling `else if` L3358 `item.upload_version` check intact MUST fail closed.
    const uploadVerLine = "if (!can(folderAccess.capabilities, 'item.upload_version')) {";
    const firstUploadVerIdx = webBffSource.indexOf(uploadVerLine);
    const secondUploadVerIdx = webBffSource.indexOf(
      uploadVerLine,
      firstUploadVerIdx + uploadVerLine.length
    );
    expect(firstUploadVerIdx).toBeGreaterThan(0);
    expect(secondUploadVerIdx).toBeGreaterThan(firstUploadVerIdx);
    const weakenedElseBranchSrc =
      webBffSource.slice(0, secondUploadVerIdx) +
      "if (!can(folderAccess.capabilities, 'folder.list')) {" +
      webBffSource.slice(secondUploadVerIdx + uploadVerLine.length);
    const weakenedElseEntries = [
      { relPath: 'domain/capabilities.ts', sourceText: capSource },
      { relPath: 'web-bff-routes.ts', sourceText: weakenedElseBranchSrc },
    ];
    const newFileCapEx = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'web-bff:uploadInit:newFileBranch_itemUploadNew'
    );
    const weakenedElseRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(weakenedElseEntries),
      weakenedElseEntries,
      newFileCapEx
    );
    expect(weakenedElseRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:newFileBranch_itemUploadNew' },
    ]);
    expect(weakenedElseRes.excludedTargets).toEqual([]);

    // 8f. R5 P2-01 counterexample 2: narrowing L3291 `if (effectiveUser.apiToken)` to `conflictPolicy === 'new_version'`
    //     while keeping inner initialScope/verifyApiTokenLiveInTx snippets intact MUST invalidate BOTH scope exclusions.
    const liveTokGuardAnchor =
      "if (effectiveUser.apiToken) {\n          const initialScope =";
    expect(webBffSource.includes(liveTokGuardAnchor)).toBe(true);
    const narrowedTokGuardSrc = webBffSource.replace(
      liveTokGuardAnchor,
      "if (effectiveUser.apiToken && conflictPolicy === 'new_version') {\n          const initialScope ="
    );
    const narrowedTokEntries = [{ relPath: 'web-bff-routes.ts', sourceText: narrowedTokGuardSrc }];
    const scopeExclusions = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) =>
        e.id === 'web-bff:uploadInit:failRename_filesCreateScope' ||
        e.id === 'web-bff:uploadInit:targetFile_filesVersionCreateScope'
    );
    const narrowedTokRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(narrowedTokEntries),
      narrowedTokEntries,
      scopeExclusions
    );
    expect(narrowedTokRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:failRename_filesCreateScope' },
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:targetFile_filesVersionCreateScope' },
    ]);
    expect(narrowedTokRes.excludedTargets).toEqual([]);

    // 8g. R6 P2-01 regression: removing EITHER outer upload-init conflictPolicy validation
    //     (L2937 targetFileId OR L2943 expectedBaseVersionId) MUST invalidate failRename_filesCreateScope.
    const failRenameEx = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'web-bff:uploadInit:failRename_filesCreateScope'
    );
    const l2937Block = `    if (targetFileId && conflictPolicy !== 'new_version') {
      return c.json(
        { error: 'targetFileId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' },
        400
      );
    }`;
    const l2943Block = `    if (expectedBaseVersionId !== null && conflictPolicy !== 'new_version') {
      return c.json(
        { error: 'expectedBaseVersionId is only allowed when conflictPolicy is new_version', code: 'INVALID_REQUEST' },
        400
      );
    }`;
    expect(webBffSource.includes(l2937Block)).toBe(true);
    expect(webBffSource.includes(l2943Block)).toBe(true);
    for (const block of [l2937Block, l2943Block]) {
      const strippedSrc = webBffSource.replace(block, '');
      const strippedEntries = [{ relPath: 'web-bff-routes.ts', sourceText: strippedSrc }];
      const strippedRes = applyAuditedEquivalentExclusions(
        discoverSecurityMutationTargetsFromFiles(strippedEntries),
        strippedEntries,
        failRenameEx
      );
      expect(strippedRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
        { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:failRename_filesCreateScope' },
      ]);
      expect(strippedRes.excludedTargets).toEqual([]);
    }

    // 8h. R7 P2-01 regression: weakening targetFileId non-empty normalization (`> 0` -> `>= 0`)
    //     MUST invalidate failRename_filesCreateScope (otherwise '' bypasses L2937 truthiness check).
    const targetFileIdNormLine =
      "typeof body?.targetFileId === 'string' && body.targetFileId.trim().length > 0";
    expect(webBffSource.includes(targetFileIdNormLine)).toBe(true);
    const weakenedNormSrc = webBffSource.replace(
      targetFileIdNormLine,
      "typeof body?.targetFileId === 'string' && body.targetFileId.trim().length >= 0"
    );
    const weakenedNormEntries = [{ relPath: 'web-bff-routes.ts', sourceText: weakenedNormSrc }];
    const weakenedNormRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(weakenedNormEntries),
      weakenedNormEntries,
      failRenameEx
    );
    expect(weakenedNormRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:failRename_filesCreateScope' },
    ]);
    expect(weakenedNormRes.excludedTargets).toEqual([]);

    // 8i. R7/R8 P3-01 regression: inline withTenantTransaction traversal MUST NOT cross an intervening concise arrow function.
    const conciseArrowFiles = [
      {
        relPath: 'repositories/concise-arrow.ts',
        sourceText: `
          export function registerConcise(app: any, db: any, withTenantTransaction: any, user: any) {
            const outerPrecondition = true;
            app.post('/x', () =>
              withTenantTransaction(db, 't', async (tx: any) => {
                if (user.apiToken) {
                  throw new Error('FORBIDDEN');
                }
              })
            );
          }
        `,
      },
    ];
    const conciseDiscovered = discoverSecurityMutationTargetsFromFiles(conciseArrowFiles);
    expect(conciseDiscovered.filter((t) => t.category === 'authz')).toHaveLength(1);
    const conciseExclusion = [
      {
        id: 'concise-boundary',
        category: 'authz' as const,
        relPath: 'repositories/concise-arrow.ts',
        enclosingFn: 'registerConcise',
        fullCondition: 'user.apiToken',
        statementText: "if (user.apiToken) { throw new Error('FORBIDDEN'); }",
        requiredSourceInvariants: [
          {
            scope: 'ancestor_statement' as const,
            relPath: 'repositories/concise-arrow.ts',
            snippets: ['const outerPrecondition = true;'],
          },
        ],
        classification: 'unreachable_defense_in_depth' as const,
        reason: 'must not inherit statements outside concise arrow handler',
      },
    ];
    const conciseRes = applyAuditedEquivalentExclusions(
      conciseDiscovered,
      conciseArrowFiles,
      conciseExclusion
    );
    expect(conciseRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'concise-boundary' },
    ]);
    expect(conciseRes.diagnostics[0]?.reason).toContain('prerequisite invariant drifted');
    expect(conciseRes.excludedTargets).toEqual([]);

    const blockArrowFiles = [
      {
        relPath: 'repositories/concise-arrow.ts',
        sourceText: `
          export function registerConcise(app: any, db: any, withTenantTransaction: any, user: any) {
            app.post('/x', () => {
              const outerPrecondition = true;
              return withTenantTransaction(db, 't', async (tx: any) => {
                if (user.apiToken) {
                  throw new Error('FORBIDDEN');
                }
              });
            });
          }
        `,
      },
    ];
    const blockArrowDiscovered = discoverSecurityMutationTargetsFromFiles(blockArrowFiles);
    expect(blockArrowDiscovered.filter((t) => t.category === 'authz')).toHaveLength(1);
    const blockArrowRes = applyAuditedEquivalentExclusions(
      blockArrowDiscovered,
      blockArrowFiles,
      conciseExclusion
    );
    expect(blockArrowRes.diagnostics).toEqual([]);
    expect(blockArrowRes.excludedTargets).toHaveLength(1);

    // 8j. R8 P2-01 regression: moving EITHER resolveTargetAccess folder lookup BEFORE its
    //     lockTenantFolderHierarchy call MUST fail closed with prerequisite invariant drifted.
    const opFolderLookupBlock = `            const opFolderAccess = await resolveTargetAccess(
              tx,
              effectiveUser,
              'folder',
              existingOp.folder_id,
              { asOf: now }
            );`;
    expect(webBffSource.includes(opFolderLookupBlock)).toBe(true);
    const reorderedReplaySrc = webBffSource
      .replace(opFolderLookupBlock, '')
      .replace(
        `            ${lockLine}`,
        `${opFolderLookupBlock}\n            ${lockLine}`
      );
    const reorderedReplayEntries = [{ relPath: 'web-bff-routes.ts', sourceText: reorderedReplaySrc }];
    const reorderedReplayRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(reorderedReplayEntries),
      reorderedReplayEntries,
      bothLockEx
    );
    expect(reorderedReplayRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInitReplay:replayPolicyRes_ok' },
    ]);
    expect(reorderedReplayRes.diagnostics[0]?.reason).toContain('prerequisite invariant drifted');
    expect(reorderedReplayRes.excludedTargets.map((e) => e.exclusionId)).toEqual([
      'web-bff:uploadInit:folderPolicyRes_ok',
    ]);

    const freshFolderLookupLine = `        const folderAccess = await resolveTargetAccess(tx, effectiveUser, 'folder', folderId, {
          asOf: now,
        });`;
    const anchoredFreshLockLine = `\n        ${lockLine}`;
    expect(webBffSource.includes(freshFolderLookupLine)).toBe(true);
    expect(webBffSource.includes(anchoredFreshLockLine)).toBe(true);
    const reorderedFreshSrc = webBffSource
      .replace(freshFolderLookupLine, '')
      .replace(
        anchoredFreshLockLine,
        `\n${freshFolderLookupLine}${anchoredFreshLockLine}`
      );
    // Verify the lookup was moved inside the fresh branch right before L3288 (not into the replay branch at L3027).
    const movedLookupPos = reorderedFreshSrc.indexOf(freshFolderLookupLine);
    const freshLockPos = reorderedFreshSrc.indexOf(anchoredFreshLockLine);
    expect(movedLookupPos).toBeGreaterThan(firstLockIdx);
    expect(movedLookupPos).toBeLessThan(freshLockPos);
    const reorderedFreshEntries = [{ relPath: 'web-bff-routes.ts', sourceText: reorderedFreshSrc }];
    const reorderedFreshRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(reorderedFreshEntries),
      reorderedFreshEntries,
      bothLockEx
    );
    expect(reorderedFreshRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      { kind: 'stale_audited_exclusion', callee: 'web-bff:uploadInit:folderPolicyRes_ok' },
    ]);
    expect(reorderedFreshRes.diagnostics[0]?.reason).toContain('prerequisite invariant drifted');
    expect(reorderedFreshRes.excludedTargets.map((e) => e.exclusionId)).toEqual([
      'web-bff:uploadInitReplay:replayPolicyRes_ok',
    ]);

    // 8k. R9 P2-01 regression: changing sync_upload_sessions insert `id: sessionId,` to `id: '',`
    //     while leaving later `session_id: sessionId,` intact MUST fail closed (no partial token suffix match).
    const syncSource = fs.readFileSync(
      path.join(SRC_ROOT, 'repositories/sync-repository.ts'),
      'utf8'
    );
    const sessionInsertIdAnchor =
      "          .insertInto('sync_upload_sessions')\n          .values({\n            id: sessionId,";
    expect(webBffSource.includes(sessionInsertIdAnchor)).toBe(true);
    const emptySessionIdSrc = webBffSource.replace(
      sessionInsertIdAnchor,
      "          .insertInto('sync_upload_sessions')\n          .values({\n            id: '',"
    );
    const sessionIdEx = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) => e.id === 'web-bff:uploadCompleteCatch:resolvedSessionId_guard'
    );
    const emptySessionEntries = [
      { relPath: 'web-bff-routes.ts', sourceText: emptySessionIdSrc },
      { relPath: 'repositories/sync-repository.ts', sourceText: syncSource },
    ];
    const emptySessionRes = applyAuditedEquivalentExclusions(
      discoverSecurityMutationTargetsFromFiles(emptySessionEntries),
      emptySessionEntries,
      sessionIdEx
    );
    expect(emptySessionRes.diagnostics.map((d) => ({ kind: d.kind, callee: d.callee }))).toEqual([
      {
        kind: 'stale_audited_exclusion',
        callee: 'web-bff:uploadCompleteCatch:resolvedSessionId_guard',
      },
    ]);
    expect(emptySessionRes.diagnostics[0]?.reason).toContain('prerequisite invariant drifted');
    expect(emptySessionRes.excludedTargets).toEqual([]);

    // 9. R2 P3-01 regression: partial diagnostic JSON summary.auditedExclusions MUST equal auditedExclusions.length.
    const partialExcluded = [
      {
        exclusionId: 'sample-ok',
        targetId: betaTarget.id,
        category: 'authz',
        relPath: 'repositories/sample.ts',
        line: betaTarget.line,
        enclosingFn: 'checkTwice',
        description: betaTarget.description,
        classification: 'unreachable_defense_in_depth',
        reason: 'ok',
      },
    ];
    const diagPayload = buildDiscoveryDiagnosticPayload(vrDrift.diagnostics, partialExcluded);
    expect(diagPayload.summary.errors).toBe(1);
    expect(diagPayload.summary.auditedExclusions).toBe(diagPayload.auditedExclusions.length);
    expect(diagPayload.summary.auditedExclusions).toBe(1);
  });

  it('Issue #51 PR 3/3: live AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS and sync DOUBLE_DEFENSE_GROUPS uniquely pin all certified sites without swallowing killed siblings', () => {
    const discovered = discoverSecurityMutationTargets(SRC_ROOT);
    expect(discovered.diagnostics ?? []).toEqual([]);
    expect(AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS).toHaveLength(13);
    expect(discovered.excludedTargets ?? []).toHaveLength(13);

    const byCat = { audit: 0, authz: 0, worker_cli_guard: 0 };
    for (const t of discovered) {
      byCat[t.category] += 1;
    }
    // Issue #45 (C-06c): +1 audit and +11 authz (390).
    // Issue #46 PR 1/2 (C-03b): +3 audit (permission.updated in updatePermissionById +
    // governance.external_share_expiry_policy.update + share_grant.revoked in revokeFileShareGrantById)
    // and +25 authz (PATCH permission + external share expiry policy guards + AccessKit
    // enforceRead/enforceWrite guards + R4/R5 post-lock actor checks, missing-perm oracle guard,
    // preview final freshness checks, projection limit check, and share-grant revoke guards);
    // all prior targets preserved.
    // R8-P1-03: removing the now-unreachable subfolder isFolderInTokenScopeInTx check
    // (superseded by post-lock refreshedRootAccess + !includeSubfolders) reduces authz by 2 (415 -> 413).
    // R9-P2-03: +1 authz target (post-lock !liveRequester check in triggerGovernanceEvent; 413 -> 414).
    // R12-P2-02: +2 authz targets (replayAccess.accessMode !== 'full' on OLTP folder create/move replay; 414 -> 416).
    // Issue #46 PR 2/2: +4 authz targets (apiToken check + cursor tenant/actor check + cursor accessEpoch check + post-snapshot finalCheck in listActiveExternalPartnerShareGrants; 416 -> 420).
    // Issue #63 PR 1/2 (C-07b): +6 authz targets (replay live-actor check + replay permission.manage / owner / trashed manage guards across grantOrUpdatePermission, updatePermissionById, revokePermissionById; 420 -> 426). Unreachable Branch A revoke replay owner check replaced with fail-closed 409 IDEMPOTENCY_CONFLICT. All 134 audit targets preserved.
    // Issue #63 PR 2/2 R2 (Codex R1 P1-2): +1 authz target (requireActiveTenantAdminInTx FOR SHARE check in legal-hold-repository.ts; 426 -> 427).
    // Issue #63 PR 2/2 R3 (Codex R2 P1-02): +1 authz target (users FOR SHARE liveActor check in registerNoteAttachment in note-repository.ts; 427 -> 428).
    // Issue #44 PR 1/2 (C-07a): extracted verifyRebindApiTokenForOpInTx & buildCompletedUploadReplayInTx
    // (428 -> 426) and pinned 4 mathematically equivalent null-guards in sync-repository.ts
    // (3 `if (!aborted) return null;` inside `.catch(() => null)` + 1 `if (!outcome.webSnapshot)`
    // before destructuring; 429 -> 425 active authz targets; 9 -> 13 audited exclusions; all 134 audit
    // and 172 worker_cli_guard targets preserved).
    // Issue #44 PR 2/2 (C-07a): extracted authorizeSyncDownloadInTx & authorizeWebDirectContentInTx
    // for 3-phase outside-TX delivery and added Phase 3 object/versionId/DLP/classification stability
    // guards (425 -> 433 active authz targets; 134 audit and 172 worker_cli_guard preserved).
    expect(byCat).toEqual({ audit: 134, authz: 433, worker_cli_guard: 172 });
    const folderPatchAuthz = discovered.filter(
      (t) =>
        t.category === 'authz' &&
        t.relPath === 'web-bff-routes.ts' &&
        t.line >= 2480 &&
        t.line <= 2575
    );
    expect(folderPatchAuthz).toHaveLength(4);
    expect(folderPatchAuthz.filter((t) => t.snippet.includes("'folder.rename'"))).toHaveLength(2);
    expect(folderPatchAuthz.filter((t) => t.snippet.includes("'classification.edit'"))).toHaveLength(1);
    expect(folderPatchAuthz.filter((t) => t.snippet.includes("accessMode !== 'full'"))).toHaveLength(1);

    // Verify both sync duplicate-defense pairs are verified as combined multi-edit targets while retaining individual compound-guard checks
    const activeAuthz = discovered.filter((t) => t.category === 'authz');
    const bootstrapGroup = activeAuthz.find(
      (t) => t.id === 'group:sync-bootstrap-root-folder-list-guards'
    );
    const deltaGroup = activeAuthz.find((t) => t.id === 'group:sync-delta-root-folder-list-guards');
    expect(bootstrapGroup?.edits).toHaveLength(2);
    expect(deltaGroup?.edits).toHaveLength(2);
    expect(
      activeAuthz.filter(
        (t) =>
          t.relPath === 'repositories/sync-repository.ts' &&
          (t.enclosingFn === 'getSyncBootstrap' || t.enclosingFn === 'getSyncDelta') &&
          t.edits.length === 1 &&
          typeof t.fullCondition === 'string' &&
          t.fullCondition.includes("'item.download'")
      )
    ).toHaveLength(2);

    // Verify killed sibling guards with identical conditions remain active (NOT excluded)
    expect(
      activeAuthz.filter(
        (t) =>
          t.relPath === 'repositories/sync-repository.ts' &&
          (t.enclosingFn === 'initSyncUpload' || t.enclosingFn === 'assertSyncRootAccess') &&
          t.fullCondition === 'user . apiToken'
      )
    ).toHaveLength(2);
    expect(
      activeAuthz.filter(
        (t) =>
          t.relPath === 'web-bff-routes.ts' &&
          t.enclosingFn === 'registerWebBffRoutes' &&
          t.fullCondition === "! can ( folderAccess . capabilities , 'item.upload_new' )"
      )
    ).toHaveLength(1);
    expect(
      activeAuthz.filter(
        (t) =>
          t.relPath === 'web-bff-routes.ts' &&
          t.enclosingFn === 'registerWebBffRoutes' &&
          t.fullCondition ===
            "effectiveUser . apiToken && ! tokenHasScope ( effectiveUser . apiToken . scopes , 'files:create' )"
      )
    ).toHaveLength(1);
    expect(
      activeAuthz.filter(
        (t) =>
          t.relPath === 'web-bff-routes.ts' &&
          t.enclosingFn === 'registerWebBffRoutes' &&
          t.fullCondition ===
            "effectiveUser . apiToken && ! tokenHasScope ( effectiveUser . apiToken . scopes , 'files:version:create' )"
      )
    ).toHaveLength(1);
  });

  it('R9-P3-01: C-12d sync exclusions fail closed on TX 2 catch removal, includeWebSnapshot flip, or undefined webSnapshot return', () => {
    const syncSource = fs.readFileSync(
      path.join(SRC_ROOT, 'repositories/sync-repository.ts'),
      'utf8'
    );
    const syncExclusions = AUDITED_EQUIVALENT_AUTHZ_EXCLUSIONS.filter(
      (e) =>
        e.id === 'sync:completeWebUploadWithStore:aborted_null_guard' ||
        e.id === 'sync:completeWebUploadWithStore:webSnapshot_null_guard'
    );
    expect(syncExclusions).toHaveLength(2);

    const runCheck = (mutatedSrc: string) => {
      const entries = [{ relPath: 'repositories/sync-repository.ts', sourceText: mutatedSrc }];
      const targets = discoverSecurityMutationTargetsFromFiles(entries);
      return applyAuditedEquivalentExclusions(targets, entries, syncExclusions);
    };

    // Baseline clean
    expect(runCheck(syncSource).diagnostics).toEqual([]);

    // (a) Remove TX 2's `.catch(() => null)` in completeWebUploadWithStore
    const tx2Anchor =
      'return { sessionKey: `${user.tenantId}/${resolvedSessionId}`, chunkKeys };\n              }).catch(() => null)';
    expect(syncSource).toContain(tx2Anchor);
    const withoutTx2Catch = syncSource.replace(
      tx2Anchor,
      'return { sessionKey: `${user.tenantId}/${resolvedSessionId}`, chunkKeys };\n              })'
    );
    expect(
      runCheck(withoutTx2Catch).diagnostics.some(
        (d) =>
          d.kind === 'stale_audited_exclusion' &&
          d.callee === 'sync:completeWebUploadWithStore:aborted_null_guard'
      )
    ).toBe(true);

    // (b) Flip `includeWebSnapshot: true` -> `false`
    expect(syncSource).toContain('includeWebSnapshot: true,');
    const falseFlag = syncSource.replace('includeWebSnapshot: true,', 'includeWebSnapshot: false,');
    expect(
      runCheck(falseFlag).diagnostics.some(
        (d) =>
          d.kind === 'stale_audited_exclusion' &&
          d.callee === 'sync:completeWebUploadWithStore:webSnapshot_null_guard'
      )
    ).toBe(true);

    // (c) Return `webSnapshot: undefined` in commitSyncUpload committed payload
    const snapRetAnchor = 'aiJobToSchedule,\n            webSnapshot,';
    expect(syncSource).toContain(snapRetAnchor);
    const undefSnap = syncSource.replace(
      snapRetAnchor,
      'aiJobToSchedule,\n            webSnapshot: undefined,'
    );
    expect(
      runCheck(undefSnap).diagnostics.some(
        (d) =>
          d.kind === 'stale_audited_exclusion' &&
          d.callee === 'sync:completeWebUploadWithStore:webSnapshot_null_guard'
      )
    ).toBe(true);
  });
});
