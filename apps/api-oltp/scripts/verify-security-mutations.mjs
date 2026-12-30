#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import pg from 'pg';
import {
  applyEditsToSource,
  classifyMutationFailure,
  discoverSecurityMutationTargets,
  transpileTsToJs,
} from './lib/security-mutation-targets.mjs';

const { Client } = pg;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(pkgDir, '..', '..');
const srcRoot = path.join(pkgDir, 'src');

const VALID_CATEGORIES = new Set(['audit', 'authz', 'worker_cli_guard']);
const STRICT_INT_RE = /^[0-9]+$/;

function requireArgValue(argv, index, flag) {
  const val = argv[index];
  if (val === undefined || val.startsWith('--') || val.trim().length === 0) {
    throw new Error(`Missing or empty value for ${flag}`);
  }
  return val;
}

function parseStrictPositiveInt(raw, flag, min = 1) {
  if (!STRICT_INT_RE.test(raw)) {
    throw new Error(`Invalid integer for ${flag}: "${raw}"`);
  }
  const n = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(n) || n < min) {
    throw new Error(`Invalid ${flag}: "${raw}" (must be >= ${min})`);
  }
  return n;
}

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    category: null,
    fileFilter: null,
    idFilter: null,
    concurrency: 4,
    jsonOut: null,
    stage2: true,
    timeoutMs: 120_000,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--no-stage2') opts.stage2 = false;
    else if (arg === '--category') {
      const cat = requireArgValue(argv, ++i, '--category');
      if (!VALID_CATEGORIES.has(cat)) {
        throw new Error(
          `Invalid --category "${cat}". Must be one of: ${[...VALID_CATEGORIES].join(', ')}`
        );
      }
      opts.category = cat;
    } else if (arg === '--file') opts.fileFilter = requireArgValue(argv, ++i, '--file');
    else if (arg === '--id') opts.idFilter = requireArgValue(argv, ++i, '--id');
    else if (arg === '--concurrency') {
      opts.concurrency = parseStrictPositiveInt(requireArgValue(argv, ++i, '--concurrency'), '--concurrency', 1);
    } else if (arg === '--json') opts.jsonOut = requireArgValue(argv, ++i, '--json');
    else if (arg === '--timeout-ms') {
      opts.timeoutMs = parseStrictPositiveInt(requireArgValue(argv, ++i, '--timeout-ms'), '--timeout-ms', 10_000);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function killProcessTree(child) {
  if (!child?.pid) return;
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch (err) {
    if (err?.code === 'ESRCH') return;
    try {
      child.kill('SIGKILL');
    } catch (innerErr) {
      if (innerErr?.code !== 'ESRCH') {
        console.error(`[verify-mutations] WARN: failed to stop pid ${child.pid}: ${innerErr?.message ?? innerErr}`);
      }
    }
  }
}

/**
 * Race-free child-process lifecycle manager: once `cleanup()` begins,
 * `shuttingDown` blocks any new spawns (e.g. after an in-flight DB reset completes).
 */
export function createProcessManager({
  spawnImpl = spawn,
  killImpl = killProcessTree,
  waitTimeoutMs = 5_000,
  onWarn = (msg) => console.error(msg),
} = {}) {
  const activeChildren = new Map(); // ChildProcess -> Promise<void>
  let shuttingDown = false;

  function runAsync(cmd, args, opts = {}) {
    if (shuttingDown) {
      return Promise.resolve({
        status: 1,
        signal: 'SIGTERM',
        stdout: '',
        stderr: 'Process manager is shutting down',
        timedOut: false,
      });
    }
    return new Promise((resolve) => {
      const child = spawnImpl(cmd, args, {
        cwd: opts.cwd,
        env: opts.env,
        detached: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let resolveExit;
      const exitPromise = new Promise((r) => {
        resolveExit = r;
      });
      activeChildren.set(child, exitPromise);

      let stdout = '';
      let stderr = '';
      let timedOut = false;
      const timer = opts.timeoutMs
        ? setTimeout(() => {
            timedOut = true;
            killImpl(child);
          }, opts.timeoutMs)
        : null;
      child.stdout?.on('data', (chunk) => {
        if (stdout.length < 32_768) stdout += chunk.toString('utf8');
      });
      child.stderr?.on('data', (chunk) => {
        if (stderr.length < 32_768) stderr += chunk.toString('utf8');
      });
      child.on('error', (err) => {
        activeChildren.delete(child);
        resolveExit();
        if (timer) clearTimeout(timer);
        resolve({ status: 1, signal: null, stdout, stderr: err.message, timedOut: false });
      });
      child.on('close', (code, signal) => {
        activeChildren.delete(child);
        resolveExit();
        if (timer) clearTimeout(timer);
        resolve({ status: code ?? 1, signal: signal ?? null, stdout, stderr, timedOut });
      });
    });
  }

  async function waitAndKillAll() {
    shuttingDown = true;
    const deadline = Date.now() + waitTimeoutMs;
    while (activeChildren.size > 0 && Date.now() < deadline) {
      const exits = [...activeChildren.values()];
      for (const child of [...activeChildren.keys()]) {
        killImpl(child);
      }
      const remainingMs = Math.max(50, deadline - Date.now());
      await Promise.race([Promise.allSettled(exits), sleep(remainingMs)]);
    }
    if (activeChildren.size > 0) {
      onWarn(
        `[verify-mutations] WARN: timed out waiting for ${activeChildren.size} child process(es) to exit before cleanup`
      );
      activeChildren.clear();
    }
  }

  return {
    runAsync,
    waitAndKillAll,
    isShuttingDown: () => shuttingDown,
    activeCount: () => activeChildren.size,
  };
}

const defaultProcManager = createProcessManager();

function runAsync(cmd, args, opts = {}) {
  return defaultProcManager.runAsync(cmd, args, opts);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatBaselineFailure(res) {
  const details = [];
  if (res.signal) details.push(`signal=${res.signal}`);
  if (res.vitestJson?.testResults) {
    for (const suite of res.vitestJson.testResults) {
      if (suite.status === 'failed') {
        if (suite.message) details.push(`${suite.name}: ${suite.message.slice(0, 300)}`);
        for (const t of suite.assertionResults ?? []) {
          if (t.status === 'failed') {
            details.push(`${t.fullName ?? t.title}: ${(t.failureMessages ?? [])[0]?.slice(0, 300) ?? ''}`);
          }
        }
      }
    }
  }
  if (details.length > 0) return details.join('\n');
  return `${res.stdout}\n${res.stderr}`.slice(-1000);
}

function mapStage1Tests(relPath) {
  const base = relPath.split(',')[0];
  const unit = [];
  const pgTests = [];

  if (base.startsWith('mcp/')) {
    unit.push('tests/unit/readonly-mcp.test.ts');
    pgTests.push('tests/pg/readonly-mcp.pg.test.ts');
  } else if (base === 'security/startup-guards.ts') {
    unit.push('tests/unit/startup-guards.test.ts', 'tests/unit/server-startup-guards.test.ts');
    pgTests.push('tests/pg/startup-db-role-guards.pg.test.ts');
  } else if (base === 'server.ts') {
    unit.push(
      'tests/unit/server-startup-guards.test.ts',
      'tests/unit/startup-guards.test.ts',
      'tests/unit/observability-retraced-otel.test.ts'
    );
    pgTests.push('tests/pg/startup-db-role-guards.pg.test.ts', 'tests/pg/oltp-foundation.pg.test.ts');
  } else if (base === 'db/migrate.ts') {
    unit.push('tests/unit/migrate-guards.test.ts');
    pgTests.push('tests/pg/oltp-foundation.pg.test.ts');
  } else if (base === 'outbox/outbox-worker.ts' || base === 'outbox/outbox-service.ts') {
    unit.push('tests/unit/worker-guards.test.ts', 'tests/unit/outbox-test-cleanup.test.ts', 'tests/unit/observability-retraced-otel.test.ts');
    pgTests.push('tests/pg/oltp-foundation.pg.test.ts', 'tests/pg/retraced-otel.pg.test.ts');
  } else if (base === 'observability/retraced-publisher.ts') {
    unit.push('tests/unit/observability-retraced-otel.test.ts');
    pgTests.push('tests/pg/retraced-otel.pg.test.ts');
  } else if (base === 'outbox/cas-gc-worker.ts' || base === 'repositories/cas-repository.ts') {
    unit.push('tests/unit/worker-guards.test.ts', 'tests/unit/cas.test.ts');
    pgTests.push(
      'tests/pg/tenant-cas.pg.test.ts',
      'tests/pg/tenant-storage-stats.pg.test.ts',
      'tests/pg/storage-tx-isolation.pg.test.ts'
    );
  } else if (base === 'outbox/ai-classification-worker.ts' || base === 'repositories/folder-ai-policy-repository.ts') {
    unit.push('tests/unit/worker-guards.test.ts', 'tests/unit/folder-ai-policy.test.ts');
    pgTests.push('tests/pg/folder-ai-policies.pg.test.ts');
  } else if (base === 'outbox/retention-purge-worker.ts' || base === 'repositories/version-retention-repository.ts') {
    unit.push('tests/unit/worker-guards.test.ts', 'tests/unit/version-retention.test.ts');
    pgTests.push('tests/pg/version-retention-restore.pg.test.ts', 'tests/pg/readonly-mcp.pg.test.ts');
  } else if (base === 'repositories/ai-governance-repository.ts') {
    unit.push('tests/unit/ai-egress-guard.test.ts');
    pgTests.push('tests/pg/ai-governance.pg.test.ts');
  } else if (base === 'repositories/api-token-repository.ts') {
    unit.push('tests/unit/api-tokens.test.ts');
    pgTests.push('tests/pg/api-tokens.pg.test.ts', 'tests/pg/idempotency-routes.pg.test.ts');
  } else if (base === 'repositories/audit-repository.ts') {
    pgTests.push('tests/pg/retraced-otel.pg.test.ts');
  } else if (base === 'repositories/auth-session-repository.ts') {
    unit.push('tests/unit/oidc-scim.test.ts');
    pgTests.push('tests/pg/oidc-scim.pg.test.ts', 'tests/pg/web-bff.pg.test.ts');
  } else if (base === 'repositories/scim-repository.ts') {
    unit.push('tests/unit/oidc-scim.test.ts');
    pgTests.push('tests/pg/oidc-scim.pg.test.ts', 'tests/pg/idempotency-routes.pg.test.ts');
  } else if (base === 'repositories/delivery-repository.ts') {
    unit.push('tests/unit/data-plane-ticket.test.ts');
    pgTests.push('tests/pg/data-plane-gateway.pg.test.ts', 'tests/pg/web-bff.pg.test.ts', 'tests/pg/api-tokens.pg.test.ts');
  } else if (base === 'repositories/authorization-repository.ts') {
    pgTests.push(
      'tests/pg/oltp-foundation.pg.test.ts',
      'tests/pg/api-tokens.pg.test.ts',
      'tests/pg/external-share-expiry.pg.test.ts'
    );
  } else if (base === 'repositories/permission-repository.ts') {
    pgTests.push(
      'tests/pg/web-bff.pg.test.ts',
      'tests/pg/optimistic-concurrency.pg.test.ts',
      'tests/pg/external-share-expiry.pg.test.ts',
      'tests/pg/share-idempotency.pg.test.ts'
    );
  } else if (base === 'repositories/draflow-governance-repository.ts') {
    unit.push('tests/unit/draflow-governance.test.ts');
    pgTests.push('tests/pg/draflow-governance.pg.test.ts');
  } else if (base === 'repositories/folder-repository.ts') {
    pgTests.push('tests/pg/oltp-foundation.pg.test.ts', 'tests/pg/web-bff.pg.test.ts');
  } else if (base === 'repositories/governance-repository.ts') {
    unit.push('tests/unit/accesskit-integration.test.ts');
    pgTests.push(
      'tests/pg/accesskit-governance.pg.test.ts',
      'tests/pg/external-share-expiry.pg.test.ts'
    );
  } else if (base === 'repositories/legal-hold-repository.ts') {
    pgTests.push('tests/pg/tenant-cas.pg.test.ts', 'tests/pg/idempotency-routes.pg.test.ts');
  } else if (base === 'repositories/note-repository.ts') {
    unit.push('tests/unit/nobita-note.test.ts');
    pgTests.push(
      'tests/pg/nobita-notes.pg.test.ts',
      'tests/pg/idempotency-routes.pg.test.ts',
      'tests/pg/storage-tx-isolation.pg.test.ts'
    );
  } else if (base === 'repositories/sync-repository.ts') {
    unit.push('tests/unit/sync-engine.test.ts');
    pgTests.push(
      'tests/pg/files-sync.pg.test.ts',
      'tests/pg/upload-operations.pg.test.ts',
      'tests/pg/web-bff.pg.test.ts',
      'tests/pg/folder-ai-policies.pg.test.ts',
      'tests/pg/storage-tx-isolation.pg.test.ts'
    );
  } else if (base === 'repositories/timeline-repository.ts') {
    pgTests.push('tests/pg/timeline-projection.pg.test.ts');
  } else if (base === 'repositories/upload-operation-repository.ts') {
    unit.push('tests/unit/upload-operations.test.ts');
    pgTests.push('tests/pg/upload-operations.pg.test.ts');
  } else if (base === 'web-bff-routes.ts') {
    pgTests.push(
      'tests/pg/web-bff.pg.test.ts',
      'tests/pg/upload-operations.pg.test.ts',
      'tests/pg/api-tokens.pg.test.ts',
      'tests/pg/folder-ai-policies.pg.test.ts',
      'tests/pg/nobita-notes.pg.test.ts'
    );
  } else if (base === 'app.ts') {
    pgTests.push(
      'tests/pg/oltp-foundation.pg.test.ts',
      'tests/pg/api-tokens.pg.test.ts',
      'tests/pg/readonly-mcp.pg.test.ts',
      'tests/pg/oidc-scim.pg.test.ts',
      'tests/pg/version-retention-restore.pg.test.ts',
      'tests/pg/files-sync.pg.test.ts',
      'tests/pg/accesskit-governance.pg.test.ts',
      'tests/pg/nobita-notes.pg.test.ts',
      'tests/pg/folder-ai-policies.pg.test.ts',
      'tests/pg/data-plane-gateway.pg.test.ts',
      'tests/pg/tenant-storage-stats.pg.test.ts',
      'tests/pg/tenant-cas.pg.test.ts'
    );
  } else {
    pgTests.push('tests/pg/oltp-foundation.pg.test.ts');
  }

  return {
    unit: [...new Set(unit)].filter((p) => fs.existsSync(path.join(pkgDir, p))),
    pg: [...new Set(pgTests)].filter((p) => fs.existsSync(path.join(pkgDir, p))),
  };
}

function listAllTestFiles() {
  const result = [];
  for (const sub of ['tests/unit', 'tests/pg']) {
    const dir = path.join(pkgDir, sub);
    for (const name of fs.readdirSync(dir).sort()) {
      if (
        name.endsWith('.test.ts') &&
        name !== 'security-mutation-targets.test.ts' &&
        name !== 'entry-layer-write-guard.test.ts'
      ) {
        result.push(`${sub}/${name}`);
      }
    }
  }
  return result;
}

function copyDirRecursive(src, dst) {
  fs.cpSync(src, dst, { recursive: true });
}

function prepareWorkerWorkspace(baseTemp, workerIdx) {
  const root = path.join(baseTemp, `w${workerIdx}`);
  const appDir = path.join(root, 'apps', 'api-oltp');
  fs.mkdirSync(appDir, { recursive: true });

  for (const name of ['node_modules', 'vendor', 'services', 'docs', 'package.json']) {
    const target = path.join(repoRoot, name);
    if (fs.existsSync(target)) {
      fs.symlinkSync(target, path.join(root, name));
    }
  }
  fs.symlinkSync(path.join(pkgDir, 'node_modules'), path.join(appDir, 'node_modules'));
  fs.symlinkSync(path.join(pkgDir, 'scripts'), path.join(appDir, 'scripts'));

  copyDirRecursive(path.join(pkgDir, 'src'), path.join(appDir, 'src'));
  copyDirRecursive(path.join(pkgDir, 'tests'), path.join(appDir, 'tests'));
  for (const cfg of ['package.json', 'tsconfig.json', 'tsconfig.build.json', 'vitest.config.ts']) {
    fs.copyFileSync(path.join(pkgDir, cfg), path.join(appDir, cfg));
  }

  return appDir;
}

async function startEphemeralPgContainer(workerIdx, registerContainer) {
  const containerName = `files-oltp-mut-${crypto.randomBytes(4).toString('hex')}-w${workerIdx}`;
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_mut';
  const startRes = spawnSync(
    'docker',
    [
      'run',
      '-d',
      '--rm',
      '--name',
      containerName,
      '-e',
      'POSTGRES_USER=postgres',
      '-e',
      `POSTGRES_PASSWORD=${pgPassword}`,
      '-e',
      `POSTGRES_DB=${dbName}`,
      '-p',
      '127.0.0.1:0:5432',
      'postgres:18-alpine',
      '-c',
      'fsync=off',
      '-c',
      'synchronous_commit=off',
      '-c',
      'full_page_writes=off',
      '-c',
      'max_connections=100',
    ],
    { encoding: 'utf8' }
  );
  if (startRes.status !== 0) {
    throw new Error(`Failed to start ${containerName}: ${startRes.stderr || startRes.stdout}`);
  }
  registerContainer(containerName);

  const portRes = spawnSync('docker', ['port', containerName, '5432/tcp'], { encoding: 'utf8' });
  const match = portRes.stdout.trim().match(/:(\d+)\s*$/);
  if (!match) {
    throw new Error(`Unexpected docker port output for ${containerName}: ${portRes.stdout}`);
  }
  const adminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${match[1]}/${dbName}`;

  let ready = false;
  for (let attempt = 0; attempt < 80; attempt += 1) {
    const client = new Client({ connectionString: adminUrl, connectionTimeoutMillis: 1000 });
    client.on('error', () => {});
    try {
      await client.connect();
      await client.query('SELECT 1');
      ready = true;
      break;
    } catch {
      // wait for initdb
    } finally {
      await client.end().catch(() => {});
    }
    await sleep(250);
  }
  if (!ready) {
    throw new Error(`Timed out waiting for ${containerName} readiness`);
  }
  return { containerName, adminUrl };
}

async function resetWorkerDatabase(baseAdminUrl, runDbName) {
  const client = new Client({ connectionString: baseAdminUrl });
  await client.connect();
  try {
    await client.query(`DROP DATABASE IF EXISTS ${runDbName} WITH (FORCE)`);
    await client.query(`CREATE DATABASE ${runDbName}`);
  } finally {
    await client.end();
  }
}

async function runVitestStructured(worker, files, timeoutMs, usePg, runOpts = {}) {
  if (defaultProcManager.isShuttingDown()) {
    return {
      status: 1,
      signal: 'SIGTERM',
      stdout: '',
      stderr: 'Runner shutting down before vitest start',
      timedOut: false,
      vitestJson: null,
    };
  }
  if (usePg) {
    await resetWorkerDatabase(worker.maintenanceUrl, worker.runDbName);
  }
  if (defaultProcManager.isShuttingDown()) {
    return {
      status: 1,
      signal: 'SIGTERM',
      stdout: '',
      stderr: 'Runner shutting down after database reset',
      timedOut: false,
      vitestJson: null,
    };
  }
  const reportFile = path.join(worker.workerDir, `.vitest-report-${crypto.randomBytes(4).toString('hex')}.json`);
  const vitestBin = path.join(pkgDir, 'node_modules', '.bin', 'vitest');
  const env = usePg ? { ...process.env, OLTP_PG_ADMIN_URL: worker.dbUrl } : { ...process.env };
  const args = ['run'];
  if (!runOpts.noBail) {
    args.push('--bail', '1');
  }
  args.push('--no-file-parallelism', '--reporter=json', `--outputFile=${reportFile}`, ...files);
  const res = await runAsync(vitestBin, args, { cwd: worker.workerDir, timeoutMs, env });
  let vitestJson = null;
  try {
    if (fs.existsSync(reportFile)) {
      vitestJson = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
    }
  } catch {
    vitestJson = null;
  } finally {
    fs.rmSync(reportFile, { force: true });
  }
  return { ...res, vitestJson };
}

async function buildDist(workerDir, timeoutMs) {
  const tscBin = path.join(pkgDir, 'node_modules', '.bin', 'tsc');
  return runAsync(tscBin, ['-p', 'tsconfig.build.json'], { cwd: workerDir, timeoutMs });
}

export function buildDiscoveryDiagnosticPayload(diagnostics, excludedTargets = []) {
  const exclusions = Array.isArray(excludedTargets) ? excludedTargets : [];
  return {
    summary: {
      total: 0,
      killed: 0,
      survived: 0,
      timeout: 0,
      errors: diagnostics.length,
      auditedExclusions: exclusions.length,
    },
    diagnostics,
    results: [],
    auditedExclusions: exclusions,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const writeEarlyJson = (payload) => {
    if (!opts.jsonOut) return;
    fs.mkdirSync(path.dirname(path.resolve(opts.jsonOut)), { recursive: true });
    fs.writeFileSync(opts.jsonOut, JSON.stringify(payload, null, 2), 'utf8');
  };

  const discovered = discoverSecurityMutationTargets(srcRoot);
  const diagnostics = discovered.diagnostics ?? [];
  if (diagnostics.length > 0) {
    console.error(`[verify-mutations] ERROR: ${diagnostics.length} unresolved discovery/exclusion diagnostic(s):`);
    for (const d of diagnostics) {
      console.error(`  [${d.kind}] ${d.relPath}:${d.line} (${d.callee}) — ${d.reason}`);
    }
    writeEarlyJson(buildDiscoveryDiagnosticPayload(diagnostics, discovered.excludedTargets ?? []));
    process.exitCode = 1;
    return;
  }
  let targets = discovered;
  let excludedTargets = discovered.excludedTargets ?? [];

  if (opts.category) {
    targets = targets.filter((t) => t.category === opts.category);
    excludedTargets = excludedTargets.filter((e) => e.category === opts.category);
  }
  if (opts.fileFilter) {
    targets = targets.filter((t) => t.relPath.includes(opts.fileFilter));
    excludedTargets = excludedTargets.filter((e) => e.relPath.includes(opts.fileFilter));
  }
  if (opts.idFilter) {
    targets = targets.filter((t) => t.id === opts.idFilter);
    excludedTargets = excludedTargets.filter(
      (e) => e.targetId === opts.idFilter || e.exclusionId === opts.idFilter
    );
  }

  const byCat = { audit: 0, authz: 0, worker_cli_guard: 0 };
  for (const t of targets) byCat[t.category] = (byCat[t.category] ?? 0) + 1;

  console.log(
    `[verify-mutations] Discovered ${targets.length} targets (audit=${byCat.audit}, authz=${byCat.authz}, worker_cli_guard=${byCat.worker_cli_guard}; auditedExclusions=${excludedTargets.length})`
  );

  if (opts.dryRun) {
    for (const t of targets) {
      console.log(`  [${t.category}] ${t.relPath}:${t.line} (${t.enclosingFn}) — ${t.description}`);
    }
    if (excludedTargets.length > 0) {
      console.log(`\n[verify-mutations] Audited equivalent/unreachable exclusions (${excludedTargets.length}):`);
      for (const ex of excludedTargets) {
        console.log(`  [${ex.category}] [${ex.classification}] ${ex.relPath}:${ex.line} (${ex.exclusionId} | ${ex.targetId}) — ${ex.reason}`);
      }
    }
    writeEarlyJson({
      summary: {
        dryRun: true,
        total: targets.length,
        auditedExclusions: excludedTargets.length,
        byCategory: byCat,
      },
      targets: targets.map((t) => ({
        id: t.id,
        category: t.category,
        relPath: t.relPath,
        line: t.line,
        enclosingFn: t.enclosingFn,
        description: t.description,
      })),
      auditedExclusions: excludedTargets,
    });
    if (targets.length === 0 && excludedTargets.length === 0) {
      console.error('[verify-mutations] ERROR: 0 matching active or excluded targets discovered.');
      process.exitCode = 1;
    }
    return;
  }

  if (targets.length === 0) {
    if (excludedTargets.length > 0) {
      console.error(
        `[verify-mutations] ERROR: 0 active targets matched (${excludedTargets.length} matched only audited exclusion(s): ${excludedTargets.map((e) => e.exclusionId).join(', ')}).`
      );
    } else {
      console.error('[verify-mutations] ERROR: 0 matching targets discovered.');
    }
    writeEarlyJson({
      summary: { total: 0, killed: 0, survived: 0, timeout: 0, errors: 1, auditedExclusions: excludedTargets.length },
      results: [],
      auditedExclusions: excludedTargets,
    });
    process.exitCode = 1;
    return;
  }

  if (process.env.OLTP_PG_ADMIN_URL?.trim()) {
    throw new Error(
      'Refusing OLTP_PG_ADMIN_URL: unset it so verify-security-mutations uses isolated per-worker ephemeral Docker PostgreSQL 18 containers.'
    );
  }

  const effectiveConcurrency = Math.min(opts.concurrency, targets.length);
  const allTests = listAllTestFiles();
  const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), 'files-oltp-mut-'));
  const containers = new Set();
  let shuttingDown = false;
  let cleanupPromise = null;

  const cleanupAsync = () => {
    if (cleanupPromise) return cleanupPromise;
    shuttingDown = true;
    cleanupPromise = (async () => {
      await defaultProcManager.waitAndKillAll();
      for (const name of containers) {
        const rmRes = spawnSync('docker', ['rm', '-fv', name], { encoding: 'utf8' });
        if (rmRes.status !== 0) {
          console.error(
            `[verify-mutations] WARN: failed to remove container ${name}: ${rmRes.stderr || rmRes.stdout}`
          );
        }
      }
      containers.clear();
      fs.rmSync(tempBase, { recursive: true, force: true });
    })();
    return cleanupPromise;
  };
  process.on('SIGINT', () => {
    void cleanupAsync().finally(() => process.exit(130));
  });
  process.on('SIGTERM', () => {
    void cleanupAsync().finally(() => process.exit(143));
  });

  try {
    const dockerCheck = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      encoding: 'utf8',
    });
    if (dockerCheck.status !== 0) {
      throw new Error('Docker daemon is required for verify-security-mutations');
    }
    console.log(
      `[verify-mutations] Starting ${effectiveConcurrency} isolated ephemeral PostgreSQL 18 container(s)...`
    );
    const settled = await Promise.allSettled(
      Array.from({ length: effectiveConcurrency }, async (_, i) => {
        const pgInfo = await startEphemeralPgContainer(i, (name) => containers.add(name));
        const workerDir = prepareWorkerWorkspace(tempBase, i);
        const runDbName = 'files_oltp_run';
        const runUrl = new URL(pgInfo.adminUrl);
        runUrl.pathname = `/${runDbName}`;
        return {
          idx: i,
          dbUrl: runUrl.toString(),
          maintenanceUrl: pgInfo.adminUrl,
          runDbName,
          workerDir,
          containerName: pgInfo.containerName,
        };
      })
    );
    const rejected = settled.find((s) => s.status === 'rejected');
    if (rejected) {
      throw rejected.reason;
    }
    const workers = settled.map((s) => s.value);
    console.log(`[verify-mutations] Ready: ${workers.map((w) => w.containerName).join(', ')}`);

    const baselineBuild = await buildDist(workers[0].workerDir, opts.timeoutMs);
    if (baselineBuild.status !== 0) {
      throw new Error(`Baseline tsc build failed:\n${baselineBuild.stderr || baselineBuild.stdout}`);
    }
    const baseDist = path.join(workers[0].workerDir, 'dist');
    for (let i = 1; i < workers.length; i += 1) {
      copyDirRecursive(baseDist, path.join(workers[i].workerDir, 'dist'));
    }

    const origSrcMap = new Map();
    const origDistMap = new Map();
    const hasMcpTargets = targets.some((t) => t.edits.some((e) => e.relPath.startsWith('mcp/')));
    for (const target of targets) {
      for (const edit of target.edits) {
        if (!origSrcMap.has(edit.relPath)) {
          origSrcMap.set(edit.relPath, fs.readFileSync(path.join(srcRoot, edit.relPath), 'utf8'));
        }
        if (edit.relPath.startsWith('mcp/') && !origDistMap.has(edit.relPath)) {
          const jsPath = path.join(baseDist, edit.relPath.replace(/\.ts$/, '.js'));
          if (fs.existsSync(jsPath)) {
            origDistMap.set(edit.relPath, fs.readFileSync(jsPath, 'utf8'));
          }
        }
      }
    }

    if (hasMcpTargets) {
      for (const relPath of origDistMap.keys()) {
        const unmutatedJs = transpileTsToJs(relPath, origSrcMap.get(relPath));
        for (const w of workers) {
          fs.writeFileSync(
            path.join(w.workerDir, 'dist', relPath.replace(/\.ts$/, '.js')),
            unmutatedJs,
            'utf8'
          );
        }
      }
    }

    // Baseline matches exact Stage 1 AND Stage 2 (files, usePg, noBail) execution parity 1:1
    const allUnitTests = allTests.filter((f) => f.startsWith('tests/unit/'));
    const allPgTests = allTests.filter((f) => f.startsWith('tests/pg/'));
    const stage1UnitTuples = new Map();
    const stage1PgTuples = new Map();
    for (const t of targets) {
      const m = mapStage1Tests(t.relPath);
      const nb = Boolean(t.requiredKilledBy);
      if (m.unit.length > 0) {
        const key = `${m.unit.join('\0')}::noBail=${nb}`;
        stage1UnitTuples.set(key, { files: m.unit, noBail: nb });
      }
      if (m.pg.length > 0) {
        const key = `${m.pg.join('\0')}::noBail=${nb}`;
        stage1PgTuples.set(key, { files: m.pg, noBail: nb });
      }
    }

    const stage1PgTimeoutMs = opts.timeoutMs * 2;
    console.log(
      `[verify-mutations] Running unmutated baseline (stage1UnitTuples=${stage1UnitTuples.size}, stage1PgTuples=${stage1PgTuples.size}, stage2Unit=${opts.stage2 ? allUnitTests.length : 0}, stage2Pg=${opts.stage2 ? allPgTests.length : 0}, stage2NoBail=true, stage1PgTimeoutMs=${stage1PgTimeoutMs}) across ${workers.length} worker(s)...`
    );

    const crossChecks = await Promise.all(
      workers.map(async (w) => ({
        idx: w.idx,
        res: await runVitestStructured(w, ['tests/pg/oltp-foundation.pg.test.ts'], stage1PgTimeoutMs, true),
      }))
    );
    for (const c of crossChecks) {
      if (c.res.status !== 0) {
        throw new Error(
          `Baseline isolation check failed on worker w${c.idx}:\n${formatBaselineFailure(c.res)}`
        );
      }
    }
    for (const tuple of stage1UnitTuples.values()) {
      const uBase = await runVitestStructured(workers[0], tuple.files, opts.timeoutMs, false, {
        noBail: tuple.noBail,
      });
      if (uBase.status !== 0) {
        throw new Error(
          `Baseline stage1 unit tuple [${tuple.files.join(', ')}] (noBail=${tuple.noBail}) failed unmutated:\n${formatBaselineFailure(uBase)}`
        );
      }
    }
    if (opts.stage2 && allUnitTests.length > 0) {
      const uBase = await runVitestStructured(workers[0], allUnitTests, opts.timeoutMs, false, {
        noBail: true,
      });
      if (uBase.status !== 0) {
        throw new Error(`Baseline stage2 full unit suite failed unmutated:\n${formatBaselineFailure(uBase)}`);
      }
    }
    for (const tuple of stage1PgTuples.values()) {
      if (
        !tuple.noBail &&
        tuple.files.length === 1 &&
        tuple.files[0] === 'tests/pg/oltp-foundation.pg.test.ts'
      ) {
        continue;
      }
      const pBase = await runVitestStructured(workers[0], tuple.files, stage1PgTimeoutMs, true, {
        noBail: tuple.noBail,
      });
      if (pBase.status !== 0) {
        throw new Error(
          `Baseline stage1 PG tuple [${tuple.files.join(', ')}] (noBail=${tuple.noBail}) failed unmutated:\n${formatBaselineFailure(pBase)}`
        );
      }
    }
    if (opts.stage2) {
      const s2Base = await runVitestStructured(workers[0], allPgTests, opts.timeoutMs * 2, true, {
        noBail: true,
      });
      if (s2Base.status !== 0) {
        throw new Error(
          `Baseline stage2 full PG suite failed unmutated:\n${formatBaselineFailure(s2Base)}`
        );
      }
    }
    console.log('[verify-mutations] Baseline passed cleanly.');

    const ndjsonPath = opts.jsonOut ? `${opts.jsonOut}.ndjson` : null;
    if (ndjsonPath) {
      fs.mkdirSync(path.dirname(path.resolve(ndjsonPath)), { recursive: true });
      fs.writeFileSync(ndjsonPath, '', 'utf8');
    }

    const results = [];
    const recordResult = (row) => {
      results.push(row);
      if (ndjsonPath) {
        fs.appendFileSync(ndjsonPath, `${JSON.stringify(row)}\n`, 'utf8');
      }
      const tag = row.status.toUpperCase().padEnd(8);
      console.log(
        `[${String(results.length).padStart(3)}/${targets.length}] ${tag} ${row.category} ${row.relPath}:${row.line} ${row.description} (${row.detail ?? row.killedBy ?? ''})`
      );
    };

    let cursor = 0;
    const startMs = Date.now();

    async function workerLoop(w) {
      while (!shuttingDown) {
        const idx = cursor++;
        if (idx >= targets.length) break;
        const target = targets[idx];
        const editsByFile = new Map();
        for (const edit of target.edits) {
          if (!editsByFile.has(edit.relPath)) editsByFile.set(edit.relPath, []);
          editsByFile.get(edit.relPath).push(edit);
        }

        const touchedPaths = [...editsByFile.keys()];
        const mcpPaths = touchedPaths.filter((p) => p.startsWith('mcp/'));
        const reqKill = target.requiredKilledBy ?? null;
        const noBail = Boolean(reqKill);

        try {
          for (const [relPath, edits] of editsByFile.entries()) {
            const mutatedTs = applyEditsToSource(origSrcMap.get(relPath), edits);
            fs.writeFileSync(path.join(w.workerDir, 'src', relPath), mutatedTs, 'utf8');
            if (relPath.startsWith('mcp/') && origDistMap.has(relPath)) {
              const emittedJs = transpileTsToJs(relPath, mutatedTs);
              fs.writeFileSync(
                path.join(w.workerDir, 'dist', relPath.replace(/\.ts$/, '.js')),
                emittedJs,
                'utf8'
              );
            }
          }

          const mapped = mapStage1Tests(target.relPath);
          const stage1All = [...mapped.unit, ...mapped.pg];

          let requiredFailedInStage1 = !reqKill;
          let handled = false;

          if (mapped.unit.length > 0) {
            const uRes = await runVitestStructured(w, mapped.unit, opts.timeoutMs, false, { noBail });
            if (uRes.timedOut || uRes.status !== 0) {
              const cls = classifyMutationFailure({
                ...uRes,
                mutatedRelPaths: touchedPaths,
                requiredKilledBy: reqKill,
              });
              if (cls.status !== 'survived') {
                recordResult({
                  id: target.id, category: target.category, status: cls.status,
                  detail: cls.detail ?? 'stage1_unit', killedBy: cls.killedBy, snippet: cls.snippet,
                  relPath: target.relPath, line: target.line, description: target.description,
                });
                handled = true;
              }
            }
          }

          if (!handled && mapped.pg.length > 0) {
            const s1 = await runVitestStructured(w, mapped.pg, stage1PgTimeoutMs, true, { noBail });
            if (s1.timedOut || s1.status !== 0) {
              const cls = classifyMutationFailure({
                ...s1,
                mutatedRelPaths: touchedPaths,
                requiredKilledBy: reqKill,
              });
              if (cls.status !== 'survived') {
                recordResult({
                  id: target.id, category: target.category, status: cls.status,
                  detail: cls.detail ?? 'stage1_pg', killedBy: cls.killedBy, snippet: cls.snippet,
                  relPath: target.relPath, line: target.line, description: target.description,
                });
                handled = true;
              }
            }
          }

          if (handled) continue;

          if (!opts.stage2) {
            recordResult({
              id: target.id, category: target.category, status: 'survived',
              detail: requiredFailedInStage1 ? 'stage1_passed_no_stage2' : 'required_test_passed',
              killedBy: null, snippet: null,
              relPath: target.relPath, line: target.line, description: target.description,
            });
            continue;
          }

          // Stage 2 runs the exact same full unit & PG sets and noBail=true as baseline (1:1 parity)
          const stage2Unit = allUnitTests;
          const stage2Pg = allPgTests;

          if (stage2Unit.length > 0) {
            const s2u = await runVitestStructured(w, stage2Unit, opts.timeoutMs, false, { noBail: true });
            if (s2u.timedOut || s2u.status !== 0) {
              const cls = classifyMutationFailure({
                ...s2u,
                mutatedRelPaths: touchedPaths,
                requiredKilledBy: reqKill,
              });
              if (cls.status !== 'survived') {
                recordResult({
                  id: target.id, category: target.category, status: cls.status,
                  detail: cls.detail ?? 'stage2_unit', killedBy: cls.killedBy, snippet: cls.snippet,
                  relPath: target.relPath, line: target.line, description: target.description,
                });
                continue;
              }
            }
          }

          if (stage2Pg.length > 0) {
            const s2p = await runVitestStructured(w, stage2Pg, opts.timeoutMs * 2, true, { noBail: true });
            if (s2p.timedOut || s2p.status !== 0) {
              const cls = classifyMutationFailure({
                ...s2p,
                mutatedRelPaths: touchedPaths,
                requiredKilledBy: reqKill,
              });
              if (cls.status !== 'survived') {
                recordResult({
                  id: target.id, category: target.category, status: cls.status,
                  detail: cls.detail ?? 'stage2_pg', killedBy: cls.killedBy, snippet: cls.snippet,
                  relPath: target.relPath, line: target.line, description: target.description,
                });
                continue;
              }
            }
          }

          recordResult({
            id: target.id, category: target.category, status: 'survived',
            detail: reqKill ? 'required_test_passed' : 'all_passed',
            killedBy: null, snippet: null,
            relPath: target.relPath, line: target.line, description: target.description,
          });
        } catch (err) {
          recordResult({
            id: target.id, category: target.category, status: 'error',
            detail: err instanceof Error ? err.message : String(err), killedBy: null, snippet: null,
            relPath: target.relPath, line: target.line, description: target.description,
          });
        } finally {
          for (const relPath of touchedPaths) {
            fs.writeFileSync(path.join(w.workerDir, 'src', relPath), origSrcMap.get(relPath), 'utf8');
          }
          for (const relPath of mcpPaths) {
            if (origDistMap.has(relPath)) {
              fs.writeFileSync(
                path.join(w.workerDir, 'dist', relPath.replace(/\.ts$/, '.js')),
                transpileTsToJs(relPath, origSrcMap.get(relPath)),
                'utf8'
              );
            }
          }
        }
      }
    }

    await Promise.all(workers.map((w) => workerLoop(w)));

    const summary = {
      total: results.length,
      killed: results.filter((r) => r.status === 'killed').length,
      survived: results.filter((r) => r.status === 'survived').length,
      timeout: results.filter((r) => r.status === 'timeout').length,
      errors: results.filter((r) => r.status === 'error').length,
      auditedExclusions: excludedTargets.length,
      elapsedSeconds: Number(((Date.now() - startMs) / 1000).toFixed(1)),
      byCategory: {},
    };
    for (const cat of ['audit', 'authz', 'worker_cli_guard']) {
      const catRows = results.filter((r) => r.category === cat);
      summary.byCategory[cat] = {
        total: catRows.length,
        killed: catRows.filter((r) => r.status === 'killed').length,
        survived: catRows.filter((r) => r.status === 'survived').length,
        timeout: catRows.filter((r) => r.status === 'timeout').length,
        errors: catRows.filter((r) => r.status === 'error').length,
        auditedExclusions: excludedTargets.filter((e) => e.category === cat).length,
      };
    }

    console.log('\n=== Security Mutation Verification Summary ===');
    console.log(JSON.stringify(summary, null, 2));

    const bad = results.filter((r) => r.status !== 'killed');
    if (bad.length > 0) {
      console.log('\n=== Survivors / Timeouts / Errors ===');
      for (const s of bad) {
        console.log(`  [${s.status.toUpperCase()}] [${s.category}] ${s.relPath}:${s.line} ${s.description} (${s.detail})`);
      }
    }

    if (opts.jsonOut) {
      fs.mkdirSync(path.dirname(path.resolve(opts.jsonOut)), { recursive: true });
      fs.writeFileSync(
        opts.jsonOut,
        JSON.stringify({ summary, results, auditedExclusions: excludedTargets }, null, 2),
        'utf8'
      );
    }

    if (summary.survived > 0 || summary.timeout > 0 || summary.errors > 0) {
      process.exitCode = 1;
    }
  } finally {
    await cleanupAsync();
  }
}

const isDirectMain =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectMain) {
  void main().catch((err) => {
    console.error('[verify-mutations] fatal:', err);
    process.exit(1);
  });
}
