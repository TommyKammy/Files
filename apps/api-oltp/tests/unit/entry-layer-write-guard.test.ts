import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  GUARD_MODULE_REPO_PATH,
  LEGACY_ENTRY_WRITE_BASELINE,
  PERMITTED_EXEMPTION_CATEGORIES,
  VERIFIED_EXEMPTIONS,
  checkBaselineAgainstBase,
  compareBaselineMonotonicity,
  computeSignatureHash,
  evaluateEntryLayerWriteGuard,
  extractBaselineFromSource,
  hasEntryLayerAstDeclarations,
  isEntryLayerFile,
  isEntryLayerSource,
  isValidBaselineEntry,
  listEntryLayerFiles,
  scanEntryLayerWritesFromFiles,
} from '../../scripts/lib/entry-layer-write-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = path.resolve(__dirname, '../../src');
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const CLI_PATH = path.resolve(__dirname, '../../scripts/verify-entry-layer-writes.mjs');

function makeBaselineFromFindings(
  findings: ReturnType<typeof scanEntryLayerWritesFromFiles>,
  domain: 'uploads' | 'folders' | 'files' | 'permissions' | 'note_attachments' = 'uploads'
) {
  const map = new Map<string, (typeof LEGACY_ENTRY_WRITE_BASELINE)[number]>();
  for (const f of findings) {
    const key = `${f.relPath}\0${f.scope}\0${f.kind}\0${f.target}\0${f.signature}`;
    const existing = map.get(key);
    if (existing) {
      map.set(key, { ...existing, expectedCount: existing.expectedCount + 1 });
    } else {
      map.set(key, {
        relPath: f.relPath,
        scope: f.scope,
        kind: f.kind,
        target: f.target,
        signature: f.signature,
        expectedCount: 1,
        domain,
        issue: '#69',
      });
    }
  }
  return [...map.values()];
}

describe('entry-layer-write-guard (Issue #69 / C-02b)', () => {
  it('enforces zero new entry-layer DB/object-store writes and zero stale baseline entries in live src', () => {
    const files = listEntryLayerFiles(SRC_ROOT);
    const rels = new Set(files.map((f) => f.relPath));
    // All HTTP/BFF/server/MCP and background worker entry files must be scanned.
    for (const required of [
      'app.ts',
      'web-bff-routes.ts',
      'server.ts',
      'mcp/server.ts',
      'outbox/ai-classification-worker.ts',
      'outbox/cas-gc-worker.ts',
      'outbox/outbox-worker.ts',
      'outbox/retention-purge-worker.ts',
    ]) {
      expect(rels.has(required), required).toBe(true);
    }

    const findings = scanEntryLayerWritesFromFiles(files);
    const result = evaluateEntryLayerWriteGuard(findings, LEGACY_ENTRY_WRITE_BASELINE);

    expect(result.malformedBaseline).toEqual([]);
    expect(result.violations).toEqual([]);
    expect(result.staleBaseline).toEqual([]);
    expect(result.ok).toBe(true);
    // Fully dynamic consistency assertions (retiring legacy sites never breaks this test).
    expect(result.totalFindings).toBe(result.totalBaselineExpected);
    expect(result.matchedBaselineCount).toBe(result.totalFindings);
    const domainSum = Object.values(result.byDomain).reduce((a, b) => a + (b ?? 0), 0);
    expect(domainSum).toBe(result.totalBaselineExpected);

    // Server, MCP, and pg-boss background workers must have zero direct writes.
    expect(findings.filter((f) => f.relPath === 'server.ts')).toEqual([]);
    expect(findings.filter((f) => f.relPath.startsWith('mcp/'))).toEqual([]);
    expect(findings.filter((f) => f.relPath.startsWith('outbox/'))).toEqual([]);

    // Policy categories cover all 4 Issue #69 categories; verified exemptions never point to HTTP/repo files
    // and narrow local_synthetic_seed to the verified ephemeral Docker mode.
    expect(new Set(PERMITTED_EXEMPTION_CATEGORIES.map((e) => e.id))).toEqual(
      new Set(['db_migrations', 'auth_users_sessions', 'operator_maintenance', 'local_synthetic_seed'])
    );
    for (const ex of VERIFIED_EXEMPTIONS) {
      expect(ex.pathPattern).not.toMatch(/\b(?:app\.ts|web-bff-routes\.ts|auth-session-repository\.ts)\b/);
    }
    const seedEx = VERIFIED_EXEMPTIONS.find((ex) => ex.id === 'local_synthetic_seed');
    expect(seedEx?.pathPattern).toContain('OLTP_PG_ADMIN_URL is unset');
    expect(seedEx?.reason).toContain('external OLTP_PG_ADMIN_URL mode is outside this exemption');
  });

  it('catches chain/predicate/clearWhere/block-alias/SQL/literal mutations using permanent fixtures (P1-01, P2-06, P3-01)', () => {
    const baseSource = `
      import { sql } from 'kysely';
      export async function handle(tx: any, user: any, sessionId: string) {
        let abortQuery = tx
          .updateTable('sync_upload_sessions')
          .set({ status: 'aborted', name: 'A B', updated_at: new Date() })
          .where('tenant_id', '=', user.tenantId)
          .where('id', '=', sessionId);
        abortQuery = user.apiToken
          ? abortQuery.where('api_token_id', '=', user.apiToken.id)
          : abortQuery.where('api_token_id', 'is', null);
        const aborted = await abortQuery.returning('id').executeTakeFirst();
        await sql<{ id: string }>\`
          UPDATE folders f
             SET classification = 'internal'
           WHERE f.tenant_id = \${user.tenantId}
             AND f.id IN (SELECT fc.descendant_id FROM folder_closures fc WHERE fc.ancestor_id = \${sessionId})
             AND f.deleted_at IS NULL
          RETURNING f.id
        \`.execute(tx);
        return aborted;
      }
    `;
    const baseFindings = scanEntryLayerWritesFromFiles([{ relPath: 'routes/fixture.ts', sourceText: baseSource }]);
    const fixtureBaseline = makeBaselineFromFindings(baseFindings);
    expect(evaluateEntryLayerWriteGuard(baseFindings, fixtureBaseline).ok).toBe(true);

    const mutations: Array<[string, (s: string) => string]> = [
      ['status aborted->committed', (s) => s.replace("status: 'aborted'", "status: 'committed'")],
      ['literal whitespace change', (s) => s.replace("name: 'A B'", "name: 'A  B'")],
      ['predicate operator = -> !=', (s) => s.replace("where('api_token_id', '=',", "where('api_token_id', '!=',")],
      ['clearWhere injection', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "abortQuery = abortQuery.clearWhere();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['extra execute()', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await abortQuery.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['block-assigned alias execute()', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "let later; { later = abortQuery; } await later.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['late .set() injection', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "abortQuery = abortQuery.set({ status: 'committed' });\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['SQL IS NULL -> IS NOT NULL past char 120', (s) => s.replace('AND f.deleted_at IS NULL', 'AND f.deleted_at IS NOT NULL')],
      ['discarded filtered builder (P1-01)', (s) => s.replace(
        'abortQuery = user.apiToken',
        'const filtered = user.apiToken'
      )],
      ['branch-assigned alias execute (P1-02)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "let later; if (user.apiToken) later = abortQuery; else later = user; await later.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['array destructured alias execute (P1-02)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const [later] = [abortQuery]; await later.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['late closure alias execute (P1-02)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const go = () => later.execute(); const later = abortQuery; await go();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['for-of loop alias execute (R5 P1-02)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "for (const query of [abortQuery, user]) { await query.execute(); }\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['named array for-of execute (R6 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch = [abortQuery, user]; for (const query of batch) { await query.execute(); }\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['array map callback execute (R6 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await Promise.all([abortQuery, user].map((query) => query.execute()));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['array push accumulation execute (R7 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch: any[] = []; if (user.apiToken) { batch.push(abortQuery); } for (const query of batch) { await query.execute(); }\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['array spread composition execute (R7 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const writes = [abortQuery]; const batch = [...writes, user]; for (const query of batch) { await query.execute(); }\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['conditional array construction execute (R8 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch = user.apiToken ? [abortQuery] : []; for (const query of batch) { await query.execute(); }\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['conditional spread array map execute (R8 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch = [...(user.apiToken ? [abortQuery] : []), user]; await Promise.all(batch.map((q) => q.execute()));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['filter Boolean map execute (R8 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await Promise.all([user.apiToken ? abortQuery : null].filter(Boolean).map((q: any) => q.execute()));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['named map callback execute (R8 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const runQ = (q: any) => q.execute(); await Promise.all([abortQuery].map(runQ));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['indexed array execute (R8 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch = [abortQuery]; await batch[0].execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['logical && filter q!=null map execute (R9 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const batch = [user.apiToken && abortQuery, user].filter((q) => q != null); await Promise.all(batch.map((q: any) => q.execute()));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['logical && filter Boolean map execute (R9 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await Promise.all([user.apiToken && abortQuery].filter(Boolean).map((q: any) => q!.execute()));\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['direct logical receiver execute (R10 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await (user.apiToken && abortQuery)?.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['direct conditional receiver execute (R10 P1-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "await (user.apiToken ? abortQuery : user).execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['object property write-builder execute (PR #80 Codex P2-3)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const pending = { query: abortQuery }; await pending.query.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['object destructured write-builder execute (PR #80 Codex P2-3)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const pending = { query: abortQuery }; const { query } = pending; await query.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['object spread write-builder execute (PR #80 Codex P2-3)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const base = { query: abortQuery }; const pending = { ...base }; await pending['query'].execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['object shorthand write-builder execute (PR #80 Codex P2-3)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "const pending = { abortQuery }; const { abortQuery: q } = pending; await q.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['block-nested var hoisted execute (R5 P2-04)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "if (user.apiToken) { var laterVar: any = abortQuery; }\n        await laterVar?.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
      ['block-nested destructured var execute (R6 P3-01)', (s) => s.replace(
        "const aborted = await abortQuery.returning('id').executeTakeFirst();",
        "if (user.apiToken) { var [laterVar]: any = [abortQuery]; }\n        await laterVar?.execute();\n        const aborted = await abortQuery.returning('id').executeTakeFirst();"
      )],
    ];

    for (const [label, mutate] of mutations) {
      const next = mutate(baseSource);
      expect(next, label).not.toBe(baseSource);
      const res = evaluateEntryLayerWriteGuard(
        scanEntryLayerWritesFromFiles([{ relPath: 'routes/fixture.ts', sourceText: next }]),
        fixtureBaseline
      );
      expect(res.ok, `expected rejection for: ${label}`).toBe(false);
    }

    // Regex literal whitespace must produce distinct signatures (P3-01).
    expect(
      computeSignatureHash("db.updateTable('files').set({ name: input.replace(/A B/g, '') }).execute()")
    ).not.toBe(
      computeSignatureHash("db.updateTable('files').set({ name: input.replace(/A  B/g, '') }).execute()")
    );
  });

  it('auto-discovers entry files by filename and AST declarations while ignoring repositories/migrations (P2-04)', () => {
    expect(isEntryLayerFile('routes/new-endpoint.ts')).toBe(true);
    expect(isEntryLayerFile('http/admin.ts')).toBe(true);
    expect(isEntryLayerFile('features/custom-routes.ts')).toBe(true);
    expect(isEntryLayerFile('outbox/new-job-worker.ts')).toBe(true);
    expect(isEntryLayerFile('repositories/folder-repository.ts')).toBe(false);
    expect(isEntryLayerFile('db/migrations/0020_test.ts')).toBe(false);
    expect(isEntryLayerFile('db/types.ts')).toBe(false);

    // Content-based AST discovery catches route modules regardless of filename.
    const routeSrc = `
      export function register(app: any, db: any) {
        app.post('/items', async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        });
      }
    `;
    expect(hasEntryLayerAstDeclarations(routeSrc)).toBe(true);
    expect(isEntryLayerSource('admin.ts', routeSrc)).toBe(true);
    expect(isEntryLayerSource('features/admin.ts', routeSrc)).toBe(true);
    expect(isEntryLayerSource('db/migrations/0099_fake.ts', routeSrc)).toBe(false);
    expect(
      scanEntryLayerWritesFromFiles([
        { relPath: 'admin.ts', sourceText: routeSrc },
        { relPath: 'features/admin.ts', sourceText: routeSrc },
      ])
    ).toHaveLength(2);

    // Named handlers, middleware `.use`, const paths, and `.on('POST', '/items', ...)` (R5 P2-01).
    const namedHandlerSrc = `
      export function register(app: any, db: any) {
        const remove = async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        };
        app.post('/items', remove);
      }
    `;
    const mwSrc = `
      export function register(app: any, db: any) {
        app.use('/items/*', async (c: any) => {
          await db.deleteFrom('files').execute();
        });
      }
    `;
    const constPathSrc = `
      export function register(app: any, db: any) {
        const p = '/const-items';
        app.post(p, async (c: any) => {
          await db.deleteFrom('files').execute();
        });
      }
    `;
    const onSrc = `
      export function register(app: any, db: any) {
        app.on('POST', '/on-items', async (c: any) => {
          await db.deleteFrom('files').execute();
        });
      }
    `;
    const wildcardMwSrc = `
      export function register(app: any, db: any) {
        app.use('*', async (c: any, next: any) => {
          await db.deleteFrom('files').execute();
          await next();
        });
      }
    `;
    const pathlessMwSrc = `
      export function register(app: any, db: any) {
        app.use(async (c: any, next: any) => {
          await db.deleteFrom('files').execute();
          await next();
        });
      }
    `;
    const scimNamedMwSrc = `
      export function register(scimApp: Hono, db: any) {
        const handler: MiddlewareHandler = async (c: any, next: any) => {
          await db.deleteFrom('files').execute();
          await next();
        };
        scimApp.use(handler);
      }
    `;
    const namedWorkerSrc = `
      export async function register(boss: PgBoss, db: any) {
        const cleanup = async () => {
          await db.deleteFrom('files').execute();
        };
        await boss.work('cleanup', cleanup);
      }
    `;
    const namedWorkerOptsSrc = `
      export async function register(boss: PgBoss, db: any) {
        const cleanup = async () => {
          await db.deleteFrom('files').execute();
        };
        await boss.work('cleanup', { batchSize: 1 }, cleanup);
      }
    `;
    const factoryRouteSrc = `
      export function register(app: Hono, db: any) {
        const makeHandler = (db: any) => async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        };
        app.post('/items', makeHandler(db));
      }
    `;
    const memberPathRouteSrc = `
      export function register(app: Hono, db: any) {
        const paths = { items: '/items' } as const;
        app.post(paths.items, async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        });
      }
    `;
    const pathlessPostRouteSrc = `
      export function register(app: Hono, db: any) {
        app.post(async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        });
      }
    `;
    const allWildcardRouteSrc = `
      export function register(app: Hono, db: any) {
        app.all('*', async (c: any) => {
          await db.deleteFrom('files').execute();
          return c.text('ok');
        });
      }
    `;
    const mwFactorySrc = `
      export function register(app: Hono, db: any) {
        const makeMw = (d: any) => async (c: any, next: any) => {
          await d.deleteFrom('files').execute();
          await next();
        };
        app.use(makeMw(db));
      }
    `;
    const memberHttpCbSrc = `
      export function register(app: Hono, db: any) {
        const handlers = {
          create: async (c: any) => {
            await db.deleteFrom('files').execute();
            return c.text('ok');
          },
        };
        app.post('/items', handlers.create);
      }
    `;
    const memberWorkerCbSrc = `
      export async function register(boss: PgBoss, db: any) {
        const handlers = {
          cleanup: async () => {
            await db.deleteFrom('files').execute();
          },
        };
        await boss.work('cleanup', handlers.cleanup);
      }
    `;
    const onErrorSrc = `
      export function register(app: Hono, db: any) {
        app.onError(async (err, c) => {
          await db.deleteFrom('files').execute();
          return c.text('failed', 500);
        });
      }
    `;
    const notFoundSrc = `
      export function register(app: Hono, db: any) {
        app.notFound(async (c) => {
          await db.deleteFrom('files').execute();
          return c.text('not found', 404);
        });
      }
    `;
    const optionsSrc = `
      export function register(app: Hono, db: any) {
        app.options('/items', async (c) => {
          await db.deleteFrom('files').execute();
          return c.text('', 204);
        });
      }
    `;
    const headSrc = `
      export function register(app: Hono, db: any) {
        app.head('/items', async (c) => {
          await db.deleteFrom('files').execute();
          return c.text('', 200);
        });
      }
    `;
    for (const src of [
      namedHandlerSrc,
      mwSrc,
      constPathSrc,
      onSrc,
      wildcardMwSrc,
      pathlessMwSrc,
      scimNamedMwSrc,
      namedWorkerSrc,
      namedWorkerOptsSrc,
      factoryRouteSrc,
      memberPathRouteSrc,
      pathlessPostRouteSrc,
      allWildcardRouteSrc,
      mwFactorySrc,
      memberHttpCbSrc,
      memberWorkerCbSrc,
      onErrorSrc,
      notFoundSrc,
      optionsSrc,
      headSrc,
    ]) {
      expect(hasEntryLayerAstDeclarations(src)).toBe(true);
      expect(scanEntryLayerWritesFromFiles([{ relPath: 'features/admin.ts', sourceText: src }])).toHaveLength(1);
    }

    // Exported Hono Handler / MiddlewareHandler module split across files (R10 P2-01).
    const splitHandlerSrc = `
      import type { Handler } from 'hono';
      export const remove = (db: any): Handler =>
        async (c) => {
          await db.deleteFrom('files').where('id', '=', c.req.param('id')).execute();
          return c.body(null, 204);
        };
    `;
    expect(hasEntryLayerAstDeclarations(splitHandlerSrc)).toBe(true);
    expect(
      scanEntryLayerWritesFromFiles([{ relPath: 'handlers/files.ts', sourceText: splitHandlerSrc }])
    ).toHaveLength(1);

    // Standalone exported read-only Hono Handler must recognize c.req.query() (PR #80 Codex P2-1).
    const standaloneReadOnlyHandler = `
      import type { Handler } from 'hono';
      export const handler: Handler = (c) => c.json(c.req.query());
      export const factory = (): Handler => (c) => c.json(c.req.query());
    `;
    expect(hasEntryLayerAstDeclarations(standaloneReadOnlyHandler)).toBe(true);
    expect(
      scanEntryLayerWritesFromFiles([{ relPath: 'handlers/read-only.ts', sourceText: standaloneReadOnlyHandler }])
    ).toEqual([]);

    // hono/factory createMiddleware/createHandlers/createFactory must mark context param 0 (PR #80 Codex P2-2).
    const factoryReadOnlyMw = `
      import { createMiddleware, createHandlers, createFactory } from 'hono/factory';
      export const mw = createMiddleware(async (c, next) => {
        const q = c.req.query();
        await next();
        return q;
      });
      export const handlers = createHandlers(async (c) => c.json(c.req.query()));
      const factory = createFactory();
      export const factoryMw = factory.createMiddleware(async (c, next) => {
        const q = c.req.query();
        await next();
        return q;
      });
    `;
    expect(hasEntryLayerAstDeclarations(factoryReadOnlyMw)).toBe(true);
    expect(
      scanEntryLayerWritesFromFiles([{ relPath: 'http/middleware.ts', sourceText: factoryReadOnlyMw }])
    ).toEqual([]);

    const factoryWriteMw = `
      import { createMiddleware } from 'hono/factory';
      export const mw = createMiddleware(async (c, next) => {
        await c.var.db.deleteFrom('files').execute();
        await next();
      });
    `;
    expect(hasEntryLayerAstDeclarations(factoryWriteMw)).toBe(true);
    expect(
      scanEntryLayerWritesFromFiles([{ relPath: 'http/middleware.ts', sourceText: factoryWriteMw }])
    ).toHaveLength(1);
  });

  it('tracks lexical scope, block reassignments, loop isolation, schema/sql destructuring, and bound query/executeQuery (P2-02)', () => {
    const findings = scanEntryLayerWritesFromFiles([
      {
        relPath: 'routes/new-endpoint.ts',
        sourceText: `
          import * as k from 'kysely';
          const { sql: q } = k;
          export function register(app: any, conn: any, client: any, keys: string[]) {
            const method = 'deleteFrom' as const;
            const s = conn.schema.withSchema('public');
            const { schema: schemaAlias } = conn;
            const run = client.query.bind(client);
            const runSafe = client.query.bind(client);
            let lateRun: any;
            lateRun = client.query.bind(client);
            let lateExec: any;
            lateExec = conn.executeQuery.bind(conn);
            let dynKey = 'selectFrom';
            {
              dynKey = 'deleteFrom';
            }
            for (const method of keys) {
              void method;
            }
            app.post('/items', async (c: any) => {
              await conn.insertInto('files').values({}).execute();
              await conn['updateTable']('folders').set({}).execute();
              await conn[method]('permissions').execute();
              await conn[dynKey]('folders').execute();
              const del = conn.deleteFrom.bind(conn);
              await del('files').execute();
              await s.createTable('scratch').execute();
              await schemaAlias.dropTable('scratch').execute();
              await conn['schema'].dropTable('evil').execute();
              await conn.schema.createType('t').execute();
              await conn.schema.refreshMaterializedView('mv').execute();
              await run('UPDATE files SET version = version + 1');
              await runSafe('SELECT 1');
              await lateRun('DELETE FROM files');
              await lateExec({ sql: 'SELECT 1' });
              await client.query.bind(client)('DELETE FROM files');
              await q\`UPDATE files SET version = 1\`.execute(conn);
              const qProp = k.sql;
              await qProp\`UPDATE files SET version = 2\`.execute(conn);
              await qProp.raw('DELETE FROM files').execute(conn);
              const { raw: rawDestr } = k.sql;
              await rawDestr('DELETE FROM files').execute(conn);
              const rawProp = k.sql.raw;
              await rawProp('DELETE FROM files').execute(conn);
              const { updateTable: sneaky } = conn;
              return sneaky;
            });
          }
          export function dropViaParam({ schema: s }: any) {
            return s.dropTable('scratch').execute();
          }
          export function otherFn(conn: any) {
            const method = 'selectFrom' as const;
            return conn[method]('files');
          }
        `,
      },
    ]);
    const kinds = findings.map((f) => f.kind);
    expect(kinds).toContain('db_insertInto');
    expect(kinds).toContain('db_updateTable');
    expect(findings.filter((f) => f.kind === 'db_deleteFrom')).toHaveLength(2);
    expect(findings.filter((f) => f.kind === 'db_bound_write')).toHaveLength(2);
    expect(kinds).toContain('db_destructured_write');
    expect(findings.filter((f) => f.kind === 'db_schema_ddl')).toHaveLength(6);
    expect(findings.filter((f) => f.kind === 'db_raw_query')).toHaveLength(3);
    expect(findings.filter((f) => f.kind === 'db_executeQuery')).toHaveLength(1);
    expect(findings.filter((f) => f.kind === 'db_raw_sql')).toHaveLength(5);
  });

  it('detects nested WITH CTE mutations, EXPLAIN ANALYZE, escape strings, SELECT INTO, REFRESH MV, and ignores read-only COPY TO (P1-02, P3-01)', () => {
    const cases: Array<[string, string]> = [
      ['cte_materialized', 'WITH moved AS MATERIALIZED (DELETE FROM files RETURNING id) SELECT * FROM moved;'],
      ['cte_not_materialized', 'WITH moved AS NOT MATERIALIZED (DELETE FROM files RETURNING id) SELECT * FROM moved;'],
      [
        'nested_with_delete',
        'WITH moved AS (WITH ids AS (SELECT 1 AS id) DELETE FROM files USING ids WHERE files.id = ids.id RETURNING files.id) SELECT * FROM moved;',
      ],
      [
        'nested_with_materialized_update',
        'WITH changed AS MATERIALIZED (WITH v AS NOT MATERIALIZED (SELECT 1) UPDATE files SET version = 2 RETURNING id) SELECT * FROM changed;',
      ],
      ['explain_analyze', 'EXPLAIN ANALYZE UPDATE files SET version = 1;'],
      ['explain_opts_analyze', 'EXPLAIN (ANALYZE, BUFFERS) DELETE FROM files;'],
      ['escape_string_semi', "SELECT E'it\\'s'; DELETE FROM files;"],
      ['select_into', 'SELECT id INTO file_snapshot FROM files;'],
      ['refresh_mv', 'REFRESH MATERIALIZED VIEW file_counts;'],
      ['copy_from', 'COPY files FROM STDIN;'],
      ['copy_delete_to', 'COPY (DELETE FROM files RETURNING id) TO STDOUT;'],
      [
        'recursive_cte_search_delete',
        'WITH RECURSIVE t(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM t WHERE id < 3) SEARCH DEPTH FIRST BY id SET ord DELETE FROM files WHERE version IN (SELECT id FROM t);',
      ],
      [
        'recursive_cte_cycle_delete',
        'WITH RECURSIVE t(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM t WHERE id < 3) CYCLE id SET is_cycle USING path DELETE FROM files WHERE version IN (SELECT id FROM t);',
      ],
      ['do_block', 'DO $$ BEGIN DELETE FROM files; END $$;'],
    ];
    for (const [name, sqlText] of cases) {
      const findings = scanEntryLayerWritesFromFiles([
        {
          relPath: 'http/sql-case.ts',
          sourceText: `
            export async function ${name}(conn: any) {
              await conn.query(${JSON.stringify(sqlText)});
            }
          `,
        },
      ]);
      expect(findings.length, `expected finding for ${name}: ${sqlText}`).toBe(1);
      expect(findings[0]!.kind).toBe('db_raw_query');
    }

    // Read-only SQL edge cases must produce ZERO findings.
    const safeCases = [
      "SELECT E'it\\'s; DELETE FROM files'",
      'EXPLAIN SELECT * FROM files',
      'EXPLAIN (ANALYZE false) UPDATE files SET version = 1',
      'COPY (SELECT id FROM files) TO STDOUT;',
      'WITH a AS (WITH b AS (SELECT 1) SELECT * FROM b) SELECT * FROM a;',
    ];
    for (const sqlText of safeCases) {
      const safe = scanEntryLayerWritesFromFiles([
        {
          relPath: 'http/sql-safe.ts',
          sourceText: `export async function f(conn: any) { await conn.query(${JSON.stringify(sqlText)}); }`,
        },
      ]);
      expect(safe, `expected zero findings for: ${sqlText}`).toEqual([]);
    }

    const findings = scanEntryLayerWritesFromFiles([
      {
        relPath: 'http/admin.ts',
        sourceText: `
          import { sql as q } from 'kysely';
          import * as k from 'kysely';
          import pg from 'pg';
          const { Client: Db } = pg;
          export async function mutate(conn: any, req: any, stmt: string) {
            const p = new Db();
            await p.query('SELECT 1; DELETE FROM files');
            await conn.query('/* a /* b */ c */ DELETE FROM files');
            await req.query('DELETE FROM files');
            await conn.executeQuery({ sql: 'SELECT 1' });
            await q\`WITH c AS (SELECT '--' AS label) DELETE FROM files\`.execute(conn);
            await k.sql.raw('TRUNCATE TABLE files').execute(conn);
            await q.raw(stmt).execute(conn);
          }
        `,
      },
    ]);
    const kinds = findings.map((f) => f.kind);
    expect(kinds).toContain('pg_direct_import');
    expect(kinds).toContain('pg_direct_client');
    expect(kinds.filter((k) => k === 'db_raw_query')).toHaveLength(3);
    expect(kinds).toContain('db_executeQuery');
    expect(kinds.filter((k) => k === 'db_raw_sql')).toHaveLength(3);
  });

  it('detects nested fs destructuring, method extraction, block reassignment, and executable child nodes (P2-03, P2-05)', () => {
    const findings = scanEntryLayerWritesFromFiles([
      {
        relPath: 'custom-routes.ts',
        sourceText: `
          import fs from 'node:fs';
          import { promises as fsp } from 'node:fs';
          import * as fsp2 from 'node:fs/promises';
          const { rm } = fsp2;
          const { writeFile } = fs.promises;
          const { promises: fspAlias } = fs;
          const { promises: { writeFile: nestedSave } } = fs;
          const extractedSave = fs.promises.writeFile;
          export async function upload(store: any, db: any, deps: any, fd: number, bufs: any[], obj: any, n: any) {
            let blockFsp: any;
            {
              blockFsp = fs.promises;
            }
            await store.deleteSessionChunks('sess-1');
            await deps.store['deleteSessionChunks']('sess-2');
            const { deleteSessionChunks, deleteObject } = store;
            await store.putObject('k', new Uint8Array(), 'text/plain');
            await fs.promises.writeFile('/tmp/x', 'data');
            await fs.promises.cp('/tmp/a', '/tmp/b');
            await writeFile('/tmp/x', 'data');
            await nestedSave('/tmp/x', 'data');
            await extractedSave('/tmp/x', 'data');
            await blockFsp.writeFile('/tmp/x', 'data');
            await fspAlias.unlink('/tmp/x');
            fs.writeSync(fd, 'data');
            fs.writevSync(fd, bufs);
            await fsp.unlink('/tmp/x');
            await fsp.truncate('/tmp/x', 0);
            await fs.promises.open('/tmp/x', 'w');
            await rm('/tmp/x');
            switch (n) {
              case db.deleteFrom('files').execute():
                break;
            }
            const { [fs.writeSync(fd, 'k')]: val } = obj;
            class A {
              [store.putObject('ck', new Uint8Array())]() {}
              [fs.writeSync(fd, 'm')](fs: string) { return fs; }
            }
            const cleanup = store.deleteSessionChunks;
            await cleanup('sess-3');
            await Promise.all(['sess-4'].map(store.deleteSessionChunks));
            let saveDestr: any;
            ({ writeFile: saveDestr } = fs.promises);
            await saveDestr('/tmp/d', 'data');
            const dynFs = await import('node:fs/promises');
            await dynFs.writeFile('/tmp/dyn', 'data');
            const { default: dynDefFs } = await import('node:fs/promises');
            await dynDefFs.writeFile('/tmp/dyndef', 'data');
            const dynDefPropFs = (await import('node:fs/promises')).default;
            await dynDefPropFs.writeFile('/tmp/dyndefprop', 'data');
            await dynDefPropFs.readFile('/tmp/readonly');
            const boundFsSave = dynFs.writeFile.bind(dynFs);
            await boundFsSave('/tmp/bound', 'data');
            // Fallback/conditional filesystem selection must preserve provenance (PR #80 Codex P2-2).
            const fallbackFs = (obj as any) ?? fsp;
            await fallbackFs.writeFile('/tmp/fallback', 'data');
            const ternaryFs = fd > 0 ? fsp : (obj as any);
            await ternaryFs.unlink('/tmp/ternary');
            // Temporary directory creation (PR #80 Codex P2-3).
            await fsp.mkdtemp('/tmp/dir-');
            fs.mkdtempSync('/tmp/dir-sync-');
            return { deleteSessionChunks, deleteObject, val, A };
          }
        `,
      },
    ]);
    const kinds = findings.map((f) => f.kind);
    expect(kinds.filter((k) => k === 'store_deleteSessionChunks')).toHaveLength(3);
    expect(findings.filter((f) => f.kind === 'store_extracted_write')).toHaveLength(2);
    expect(findings.filter((f) => f.kind === 'store_putObject')).toHaveLength(2);
    expect(kinds.filter((k) => k === 'store_destructured_write')).toHaveLength(2);
    expect(findings.filter((f) => f.kind === 'fs_write_import')).toHaveLength(4);
    expect(findings.filter((f) => f.kind === 'fs_write')).toHaveLength(24);
    expect(findings.filter((f) => f.kind === 'db_deleteFrom')).toHaveLength(1);
  });

  it('produces zero false positives on read-only queries and catches Hono context shadowing including late declarations (P2-04)', () => {
    const clean = scanEntryLayerWritesFromFiles([
      {
        relPath: 'routes/clean.ts',
        sourceText: `
          import { sql } from 'kysely';
          import fs, { promises as fsp } from 'node:fs';
          import { withTenantTransaction } from '../db/connection.js';
          import { createFolder } from '../repositories/folder-repository.js';
          export function register(app: any, db: any, store: any) {
            app.get('/items', async (c: any) => {
              const limit = c.req.query('limit');
              const k = c['req'].query('k');
              const getQ = c.req.query.bind(c.req);
              await sql\`SELECT 1\`.execute(db);
              await db.query('WITH x AS (SELECT 1) SELECT * FROM files FOR UPDATE OF files');
              await db.query("WITH c AS (SELECT 'DELETE FROM files' AS msg) SELECT * FROM c");
              await db.selectFrom('files').selectAll().execute();
              const expr = sql\`version + 1\`;
              const great = sql\`GREATEST(a, \${limit})\`;
              const bytes = await store.getObject(k);
              const fh = await fsp.open('/tmp/r', 'r');
              const fhOmitted = await fsp.open('/tmp/r');
              const fhUndefined = await fsp.open('/tmp/r', undefined);
              fs.open('/tmp/r', (_err: any, _fd: any) => {});
              await withTenantTransaction(db, 't1', (tx: any) => createFolder(tx, { name: 'a' }));
              return { expr, great, bytes, fh, fhOmitted, fhUndefined, getQ };
            });
            // Named handler, const path, and .on('GET', ...) must also recognize Hono c.req.query() (R6 P2-03).
            const list = (c: any) => c.json(c.req.query());
            app.get('/named-items', list);
            const itemsPath = '/const-items';
            app.get(itemsPath, (c: any) => c.json(c.req.query()));
            app.on('GET', '/on-items', (c: any) => c.json(c.req.query()));
            // Multiple pathless middleware handlers must also recognize Hono c.req.query() (R7 P3-01).
            const inspect = async (c: any, next: any) => {
              const params = c.req.query();
              await next();
              return params;
            };
            const audit = async (_: any, next: any) => {
              await next();
            };
            app.use(inspect, audit);
            // Read-only Hono handler factory, onError, member handler, and pathless named handler (R8 P3-01, R9 P2-01/P3-01).
            const makeHandler = (_d: any) => async (c: any) => c.json(c.req.query());
            app.post('/factory-items', makeHandler(db));
            app.onError((_err: any, c: any) => c.json(c.req.query()));
            const handlers = {
              create: async (c: any) => c.json(c.req.query()),
            };
            app.post('/member-items', handlers.create);
          }
          export function registerExplicit(app: Hono) {
            const list = async (c: any) => c.json(c.req.query());
            app.post(list);
            app.head('/head-items', (c: any) => c.json(c.req.query()));
          }
          export function registerInferred() {
            // Inferred const app = new Hono() must also recognize pathless named handlers (R10 P3-01).
            const app = new Hono();
            const list = async (c: any) => c.json(c.req.query());
            app.post(list);
            app.head('/head-items', (c: any) => c.json(c.req.query()));
            // Hono req alias and destructuring must preserve provenance (PR #80 Codex P2).
            app.get('/req-alias', (c: any) => {
              const req = c.req;
              const r = req;
              return c.json(r.query());
            });
            app.get('/req-destr-body', (c: any) => {
              const { req } = c;
              return c.json(req.query());
            });
            app.get('/req-destr-param', ({ req }: any) => req.query());
            app.get('/req-destr-rename', ({ req: r }: any) => r.query());
            // Non-pg classes named Client / Pool must not trigger pg_direct_client (PR #80 Codex P2).
            class Client { read() { return 'metadata'; } }
            class Pool { stats() { return 0; } }
            app.get('/non-pg-client', (c: any) => c.json({ a: new Client().read(), b: new Pool().stats() }));
          }
        `,
      },
    ]);
    expect(clean).toEqual([]);

    const shadowed = scanEntryLayerWritesFromFiles([
      {
        relPath: 'routes/shadow.ts',
        sourceText: `
          export function register(app: any, deps: any) {
            app.get('/x', async (c: any) => {
              const run = async (c: { req: any }) => c.req.query('DELETE FROM files');
              const runDestr = async ({ c }: { c: { req: any } }) => c.req.query('DELETE FROM files');
              const runLocal = () => {
                const c = { req: deps };
                return c.req.query('DELETE FROM files');
              };
              const runLateClosure = async () => {
                const read = () => c.req.query('DELETE FROM files');
                const c = { req: deps };
                await read();
              };
              const runVarHoist = () => {
                if (true) {
                  var c = { req: deps };
                }
                return c.req.query('DELETE FROM files');
              };
              const runReassignedReq = () => {
                let req: any = c.req;
                req = deps;
                return req.query('DELETE FROM files');
              };
              const runConditionalReq = () => {
                const req: any = deps.flag ? c.req : deps;
                return req.query('DELETE FROM files');
              };
              await run(deps);
              await runDestr({ c: deps });
              await runLocal();
              await runLateClosure();
              await runVarHoist();
              await runReassignedReq();
              await runConditionalReq();
              return c.text('done');
            });
            app.get('/default-req', ({ req = deps }: any) => req.query('DELETE FROM files'));
          }
        `,
      },
    ]);
    expect(shadowed.filter((f) => f.kind === 'db_raw_query')).toHaveLength(8);
  });

  it('enforces strict hash signature ratchet, deduplicated domain totals, and fail-closed base monotonicity (P2-01, P3-01)', () => {
    const baseEntry = {
      relPath: 'app.ts',
      scope: 'POST /x',
      kind: 'store_deleteObject',
      target: 'syncObjectStore',
      signature: computeSignatureHash('syncObjectStore.deleteObject(oldKey)'),
      expectedCount: 1,
      domain: 'uploads' as const,
      issue: '#69',
    };
    const oldFinding = {
      relPath: 'app.ts',
      line: 10,
      scope: 'POST /x',
      kind: 'store_deleteObject',
      target: 'syncObjectStore',
      signature: computeSignatureHash('syncObjectStore.deleteObject(oldKey)'),
      snippet: 'syncObjectStore.deleteObject(oldKey)',
    };
    const replacedFinding = {
      ...oldFinding,
      signature: computeSignatureHash('syncObjectStore.deleteObject(newKey)'),
      snippet: 'syncObjectStore.deleteObject(newKey)',
    };

    const replaced = evaluateEntryLayerWriteGuard([replacedFinding], [baseEntry]);
    expect(replaced.ok).toBe(false);
    expect(replaced.violations).toHaveLength(1);
    expect(replaced.staleBaseline).toHaveLength(1);

    const exceeded = evaluateEntryLayerWriteGuard([oldFinding, { ...oldFinding, line: 20 }], [baseEntry]);
    expect(exceeded.ok).toBe(false);
    expect(exceeded.violations[0]!.reason).toBe('baseline_count_exceeded');

    // Duplicate malformed entry must NOT inflate byDomain (P3-01).
    const dupCheck = evaluateEntryLayerWriteGuard([oldFinding], [baseEntry, baseEntry]);
    expect(dupCheck.ok).toBe(false);
    expect(dupCheck.malformedBaseline).toHaveLength(1);
    expect(dupCheck.totalBaselineExpected).toBe(1);
    expect(dupCheck.byDomain.uploads).toBe(1);

    // Invalid fields, non-hash signature, bad domain/issue/count rejected.
    const malformed = evaluateEntryLayerWriteGuard([], [
      baseEntry,
      baseEntry,
      { ...baseEntry, target: 'a', domain: 'invalid' as 'uploads' },
      { ...baseEntry, target: 'b', issue: 'not-an-issue' },
      { ...baseEntry, target: 'c', signature: 'plain-truncated-sig' },
      { ...baseEntry, target: 'd', expectedCount: 0 },
    ]);
    expect(malformed.ok).toBe(false);
    expect(malformed.malformedBaseline).toHaveLength(5);
    expect(isValidBaselineEntry(null)).toBe(false);

    // Safe AST extraction rejects non-literal expressions AND syntax errors.
    const extracted = extractBaselineFromSource(
      `export const LEGACY_ENTRY_WRITE_BASELINE = [${JSON.stringify(baseEntry)}];`
    );
    expect(extracted.ok).toBe(true);
    if (extracted.ok) expect(extracted.baseline).toEqual([baseEntry]);
    expect(extractBaselineFromSource('export const LEGACY_ENTRY_WRITE_BASELINE = [foo()];').ok).toBe(false);
    expect(extractBaselineFromSource('export const LEGACY_ENTRY_WRITE_BASELINE = [').ok).toBe(false);

    // Monotonicity fails closed on malformed or duplicate entries in EITHER previous or next baseline.
    expect(compareBaselineMonotonicity([baseEntry], []).ok).toBe(true);
    expect(compareBaselineMonotonicity([{ ...baseEntry, expectedCount: 2 }], [baseEntry]).ok).toBe(true);
    expect(compareBaselineMonotonicity([], [baseEntry]).ok).toBe(false);
    expect(compareBaselineMonotonicity([baseEntry], [{ ...baseEntry, expectedCount: 2 }]).ok).toBe(false);
    expect(compareBaselineMonotonicity([{} as typeof baseEntry], []).ok).toBe(false);
    expect(
      compareBaselineMonotonicity(
        [baseEntry, { ...baseEntry, expectedCount: 5 }],
        [{ ...baseEntry, expectedCount: 4 }]
      ).ok
    ).toBe(false);

    // Base comparison against live repo (skipped only on initial introduction PR; enforced once present).
    const baseCheck = checkBaselineAgainstBase({
      repoRoot: REPO_ROOT,
      nextBaseline: LEGACY_ENTRY_WRITE_BASELINE,
    });
    expect(baseCheck.ok).toBe(true);
    expect(['checked', 'skipped_initial_introduction']).toContain(baseCheck.status);

    // Non-repo directory fails closed instead of skipping.
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'entry-write-guard-nogit-'));
    try {
      const noGit = checkBaselineAgainstBase({ repoRoot: emptyDir, baseRef: 'main', nextBaseline: [] });
      expect(noGit.ok).toBe(false);
      expect(noGit.status).toBe('error');
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }

    // Controlled temporary git repo proves coordinated expansion and syntax-broken base fail closed.
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'entry-write-guard-test-'));
    try {
      const guardFile = path.join(tmpRepo, GUARD_MODULE_REPO_PATH);
      fs.mkdirSync(path.dirname(guardFile), { recursive: true });
      fs.writeFileSync(
        guardFile,
        `export const LEGACY_ENTRY_WRITE_BASELINE = [${JSON.stringify(baseEntry)}];\n`,
        'utf8'
      );
      execFileSync('git', ['init', '-b', 'main'], { cwd: tmpRepo, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: tmpRepo, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tmpRepo, stdio: 'ignore' });
      execFileSync('git', ['add', '.'], { cwd: tmpRepo, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'base'], { cwd: tmpRepo, stdio: 'ignore' });

      const expanded = {
        ...baseEntry,
        signature: computeSignatureHash('syncObjectStore.deleteObject(addedKey)'),
      };
      const rejected = checkBaselineAgainstBase({
        repoRoot: tmpRepo,
        baseRef: 'main',
        nextBaseline: [baseEntry, expanded],
      });
      expect(rejected.ok).toBe(false);
      expect(rejected.status).toBe('checked');
      expect(rejected.regressions).toHaveLength(1);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  it('runs verify-entry-layer-writes CLI cleanly with --json and resolver-backed --check-base (P1-03)', () => {
    const stdout = execFileSync(process.execPath, [CLI_PATH, '--json', '--check-base'], {
      encoding: 'utf8',
    });
    const report = JSON.parse(stdout) as {
      ok: boolean;
      totalFindings: number;
      totalBaselineExpected: number;
      byDomain: Record<string, number>;
      scannedFiles: string[];
      baseCheck?: { ok: boolean; status: string };
    };
    expect(report.ok).toBe(true);
    expect(report.totalFindings).toBe(report.totalBaselineExpected);
    const domainSum = Object.values(report.byDomain).reduce((a, b) => a + b, 0);
    expect(domainSum).toBe(report.totalBaselineExpected);
    expect(report.scannedFiles).toContain('outbox/outbox-worker.ts');
    expect(report.baseCheck?.ok).toBe(true);
    expect(['checked', 'skipped_initial_introduction']).toContain(report.baseCheck?.status);
  });
});
