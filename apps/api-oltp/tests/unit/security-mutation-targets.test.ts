import path from 'node:path';
import os from 'node:os';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  applyEditsToSource,
  classifyMutationFailure,
  discoverSecurityMutationTargets,
  discoverSecurityMutationTargetsFromFiles,
  groupDoubleDefenseTargets,
  inspectSecurityMutationTargetsFromFiles,
  transpileTsToJs,
  transpileValidCheck,
} from '../../scripts/lib/security-mutation-targets.mjs';
import { createProcessManager } from '../../scripts/verify-security-mutations.mjs';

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
    const targets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    expect(targets.some((t) => t.category === 'audit' && t.description.includes('sync.upload.committed'))).toBe(true);
    expect(targets.some((t) => t.category === 'audit' && t.relPath === 'web-bff-routes.ts' && t.description.includes('permission.updated'))).toBe(true);
    expect(targets.some((t) => t.category === 'audit' && t.relPath === 'web-bff-routes.ts' && t.description.includes('permission.revoked'))).toBe(true);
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/authorization-repository.ts' && t.line >= 520 && t.line <= 532)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/governance-repository.ts' && t.line >= 424 && t.line <= 436)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/draflow-governance-repository.ts' && t.line >= 430 && t.line <= 435)).toBe(true);
    expect(liveTargets.some((t) => t.category === 'authz' && t.relPath === 'repositories/draflow-governance-repository.ts' && t.line >= 3196 && t.line <= 3207)).toBe(true);
  });

  it('P2-01: produces audit-only mutations for multi-effect audit+outbox helpers without removing Outbox writes', () => {
    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    const webBffSrc = fs.readFileSync(path.join(SRC_ROOT, 'web-bff-routes.ts'), 'utf8');
    const shareTargets = liveTargets.filter(
      (t) =>
        t.category === 'audit' &&
        t.relPath === 'web-bff-routes.ts' &&
        (t.description.includes('permission.updated') || t.description.includes('permission.revoked'))
    );
    expect(shareTargets.length).toBeGreaterThanOrEqual(2);
    for (const target of shareTargets) {
      const mutated = applyEditsToSource(webBffSrc, target.edits);
      expect(mutated).toContain('__mutSkipAudit');
      expect(mutated).toContain('enqueueOutboxEvent(');
      expect(transpileValidCheck('web-bff-routes.ts', mutated).ok).toBe(true);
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    const hasGuard = (rel: string, minLine: number, maxLine: number) =>
      liveTargets.some(
        (t) => t.category === 'worker_cli_guard' && t.relPath === rel && t.line >= minLine && t.line <= maxLine
      );
    expect(hasGuard('outbox/outbox-worker.ts', 289, 295)).toBe(true);
    expect(hasGuard('outbox/outbox-worker.ts', 363, 368)).toBe(true);
    expect(hasGuard('outbox/outbox-worker.ts', 405, 410)).toBe(true);
    expect(hasGuard('outbox/outbox-service.ts', 411, 416)).toBe(true);
    expect(hasGuard('repositories/folder-ai-policy-repository.ts', 1445, 1450)).toBe(true);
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    const hasAuthz = (rel: string, minLine: number, maxLine: number) =>
      liveTargets.some((t) => t.category === 'authz' && t.relPath === rel && t.line >= minLine && t.line <= maxLine);
    expect(hasAuthz('app.ts', 3019, 3025)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 2652, 2658)).toBe(true);
    for (const line of [633, 756, 2373, 3253, 3281, 3316]) {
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
    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    const hasCatLine = (cat: string, rel: string, minLine: number, maxLine: number) =>
      liveTargets.some(
        (t) => t.category === cat && t.relPath === rel && t.line >= minLine && t.line <= maxLine
      );

    // R3-P1-02
    expect(hasCatLine('worker_cli_guard', 'outbox/outbox-service.ts', 337, 340)).toBe(true);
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
    for (const line of [1149, 1156, 1166, 1202, 1781]) {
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    expect(
      liveTargets.some(
        (t) =>
          t.category === 'worker_cli_guard' &&
          t.relPath === 'observability/retraced-publisher.ts' &&
          t.line === 573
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

    const liveTargets = discoverSecurityMutationTargets(SRC_ROOT, { groups: [] });
    expect(
      liveTargets.some(
        (t) => t.category === 'authz' && t.relPath === 'repositories/api-token-repository.ts' && t.line === 976
      )
    ).toBe(true);
    expect(
      liveTargets.some(
        (t) => t.category === 'authz' && t.relPath === 'repositories/api-token-repository.ts' && t.line === 995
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
    expect(hasAuthz('repositories/sync-repository.ts', 1494)).toBe(true);
    expect(hasAuthz('repositories/sync-repository.ts', 1693)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 3817)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 3906)).toBe(true);
    expect(hasAuthz('web-bff-routes.ts', 4125)).toBe(true);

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
});
