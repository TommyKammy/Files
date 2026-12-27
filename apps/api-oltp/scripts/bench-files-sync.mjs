#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import pg from 'pg';
import { createOltpApp } from '../dist/app.js';
import { createOltpDb, withTenantTransaction } from '../dist/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../dist/db/migrate.js';
import { createFolder } from '../dist/repositories/folder-repository.js';
import { createFsSyncObjectStore } from '../dist/repositories/sync-object-store.js';
import {
  buildRoleUrl,
  parseArgValue,
  parsePeakRssMiB,
  parsePositiveIntArg,
  resolveDockerHostPort,
  waitForPgReady,
} from './lib/bench-utils.mjs';

const { Pool } = pg;

process.env.NODE_ENV = 'test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const manifestPath = path.join(repoRoot, 'services/content-engine/Cargo.toml');
const releaseSyncBin = path.join(repoRoot, 'services/content-engine/target/release/files-sync');

function runCmd(cmd, args, opts = {}) {
  return spawnSync(cmd, args, {
    encoding: 'utf8',
    stdio: opts.stdio ?? 'pipe',
    cwd: opts.cwd,
    env: opts.env,
    maxBuffer: 50 * 1024 * 1024,
  });
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('failed to allocate port')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function ensureReleaseBinary(rebuild) {
  if (!rebuild && fs.existsSync(releaseSyncBin)) {
    return releaseSyncBin;
  }
  console.log('[bench-files-sync] Building Rust files-sync (--release --locked)...');
  const build = runCmd(
    'cargo',
    ['build', '--manifest-path', manifestPath, '--bin', 'files-sync', '--release', '--locked'],
    { stdio: 'inherit' }
  );
  if (build.status !== 0) {
    throw new Error(`cargo build --release failed with status ${build.status}`);
  }
  return releaseSyncBin;
}

function startEphemeralPostgres() {
  const dockerCheck = runCmd('docker', ['info', '--format', '{{.ServerVersion}}']);
  if (dockerCheck.status !== 0) {
    throw new Error(`Docker daemon is required when OLTP_PG_ADMIN_URL is unset: ${dockerCheck.stderr}`);
  }
  const containerName = `files-ac25-sync-${crypto.randomBytes(4).toString('hex')}`;
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_sync_bench';

  const startRes = runCmd('docker', [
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
  ]);
  if (startRes.status !== 0) {
    throw new Error(`Failed to start postgres:18-alpine: ${startRes.stderr || startRes.stdout}`);
  }
  const port = resolveDockerHostPort(containerName, '5432/tcp');
  return {
    containerName,
    adminUrl: `postgres://postgres:${pgPassword}@127.0.0.1:${port}/${dbName}`,
  };
}

function fillDeterministicBuffer(sizeBytes, seed) {
  const buf = Buffer.allocUnsafe(sizeBytes);
  let state = (0x9e3779b9 ^ seed) >>> 0;
  let offset = 0;
  while (offset + 4 <= sizeBytes) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    buf.writeUInt32LE(state, offset);
    offset += 4;
  }
  while (offset < sizeBytes) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    buf[offset] = state & 0xff;
    offset += 1;
  }
  return buf;
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

async function runSyncCli({ binPath, serverUrl, folderId, dir, tenantId, userId, chunkSize, concurrency }) {
  const args = [
    'sync',
    '--server',
    serverUrl,
    '--folder-id',
    folderId,
    '--dir',
    dir,
    '--tenant-id',
    tenantId,
    '--user-id',
    userId,
    '--chunk-size',
    String(chunkSize),
    '--concurrency',
    String(concurrency),
  ];

  const t0 = performance.now();
  let cmd = binPath;
  let cmdArgs = args;
  if (process.platform === 'darwin' || process.platform === 'linux') {
    const flag = process.platform === 'darwin' ? '-l' : '-v';
    cmd = '/usr/bin/time';
    cmdArgs = [flag, binPath, ...args];
  }

  const res = await new Promise((resolve, reject) => {
    const child = spawn(cmd, cmdArgs, { stdio: ['ignore', 'pipe', 'pipe'] });
    const stdoutChunks = [];
    const stderrChunks = [];
    child.stdout.on('data', (chunk) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk) => stderrChunks.push(chunk));
    child.on('error', reject);
    child.on('close', (status) => {
      resolve({
        status,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
      });
    });
  });
  const peakRssMiB =
    process.platform === 'darwin' || process.platform === 'linux'
      ? parsePeakRssMiB(res.stderr ?? '', process.platform)
      : null;

  const elapsedMs = Number((performance.now() - t0).toFixed(2));
  if (res.status !== 0) {
    throw new Error(
      `files-sync failed (status=${res.status}):\nstdout=${res.stdout}\nstderr=${res.stderr}`
    );
  }
  let summary = null;
  const trimmed = (res.stdout ?? '').trim();
  if (trimmed) {
    try {
      summary = JSON.parse(trimmed);
    } catch {
      summary = { raw: trimmed };
    }
  }
  const serverRssMiB = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
  return { elapsedMs, peakRssMiB, serverRssMiB, summary };
}

function verifyDirHashes(dir, expectedMap) {
  for (const [relPath, expectedHash] of expectedMap.entries()) {
    const full = path.join(dir, relPath);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing synced file: ${relPath}`);
    }
    const actualHash = sha256File(full);
    if (actualHash !== expectedHash) {
      throw new Error(`SHA-256 mismatch on ${relPath}: expected=${expectedHash} actual=${actualHash}`);
    }
  }
}

async function createRootFolder(db, tenantId, userId, name) {
  const created = await withTenantTransaction(db, tenantId, (tx) =>
    createFolder(tx, {
      tenantId,
      actorId: userId,
      actorEmail: 'bench-sync@example.test',
      parentId: null,
      name,
    })
  );
  return created.folderId;
}

async function main() {
  const largeFiles = parsePositiveIntArg(process.argv, '--large-files=', 8);
  const largeSizeMb = parsePositiveIntArg(process.argv, '--large-size-mb=', 8);
  const smallFiles = parsePositiveIntArg(process.argv, '--small-files=', 500);
  const smallSizeKb = parsePositiveIntArg(process.argv, '--small-size-kb=', 16);
  const chunkSize = parsePositiveIntArg(process.argv, '--chunk-size=', 1_048_576);
  const concurrency = parsePositiveIntArg(process.argv, '--concurrency=', 4);
  const rebuild = process.argv.includes('--rebuild');
  const jsonOut = parseArgValue(process.argv, '--json=', null);

  const binPath = ensureReleaseBinary(rebuild);

  let ephemeral = null;
  const adminUrl = process.env.OLTP_PG_ADMIN_URL || (ephemeral = startEphemeralPostgres()).adminUrl;
  const appRole = 'files_app_sync_bench';
  const appPassword = `app_${crypto.randomBytes(12).toString('hex')}`;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ac25-files-sync-'));
  const storeDir = path.join(tmpRoot, 'store');
  const largeDirA = path.join(tmpRoot, 'large-a');
  const largeDirB = path.join(tmpRoot, 'large-b');
  const smallDirA = path.join(tmpRoot, 'small-a');
  const smallDirB = path.join(tmpRoot, 'small-b');
  for (const d of [storeDir, largeDirA, largeDirB, smallDirA, smallDirB]) {
    fs.mkdirSync(d, { recursive: true });
  }

  let adminPool = null;
  let dbHandle = null;
  let closeServer = null;

  try {
    await waitForPgReady(adminUrl, 30_000);
    adminPool = new Pool({ connectionString: adminUrl, max: 4 });
    await runOltpMigrations(adminPool);
    await provisionAppRuntimeRole(adminPool, { roleName: appRole, password: appPassword });
    dbHandle = createOltpDb(buildRoleUrl(adminUrl, appRole, appPassword), { max: 16 });

    const tenantId = `tenant-sync-bench-${crypto.randomBytes(4).toString('hex')}`;
    const userId = `user-sync-bench-${crypto.randomBytes(4).toString('hex')}`;
    await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
      await tx.insertInto('tenants').values({ id: tenantId, name: 'Sync Bench Tenant', slug: tenantId }).execute();
      await tx
        .insertInto('users')
        .values({
          id: userId,
          tenant_id: tenantId,
          email: 'bench-sync@example.test',
          display_name: 'Sync Bench User',
          role: 'sys_admin',
          user_type: 'member',
          status: 'active',
        })
        .execute();
    });

    const largeFolderId = await createRootFolder(dbHandle.db, tenantId, userId, 'BenchLargeRoot');
    const smallFolderId = await createRootFolder(dbHandle.db, tenantId, userId, 'BenchSmallRoot');

    const syncObjectStore = createFsSyncObjectStore(storeDir);
    const app = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      syncObjectStore,
    });
    const port = await getFreePort();
    const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port });
    await new Promise((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
    const serverUrl = `http://127.0.0.1:${port}`;
    closeServer = () =>
      new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));

    // Workload A: Large binary files
    const largeBytesPerFile = largeSizeMb * 1024 * 1024;
    const largeTotalBytes = largeFiles * largeBytesPerFile;
    const largeTotalMiB = largeTotalBytes / (1024 * 1024);
    const largeHashes = new Map();
    for (let i = 0; i < largeFiles; i += 1) {
      const name = `large-${String(i).padStart(3, '0')}.bin`;
      const buf = fillDeterministicBuffer(largeBytesPerFile, 1000 + i);
      fs.writeFileSync(path.join(largeDirA, name), buf);
      largeHashes.set(name, crypto.createHash('sha256').update(buf).digest('hex'));
    }

    console.log(
      `[bench-files-sync] Workload A: ${largeFiles} x ${largeSizeMb} MiB (${largeTotalMiB} MiB), chunk=${chunkSize}, concurrency=${concurrency}...`
    );
    const largeUpload = await runSyncCli({
      binPath,
      serverUrl,
      folderId: largeFolderId,
      dir: largeDirA,
      tenantId,
      userId,
      chunkSize,
      concurrency,
    });
    const largeNoop = await runSyncCli({
      binPath,
      serverUrl,
      folderId: largeFolderId,
      dir: largeDirA,
      tenantId,
      userId,
      chunkSize,
      concurrency,
    });
    const largeDownload = await runSyncCli({
      binPath,
      serverUrl,
      folderId: largeFolderId,
      dir: largeDirB,
      tenantId,
      userId,
      chunkSize,
      concurrency,
    });
    verifyDirHashes(largeDirB, largeHashes);

    // Workload B: Many small files
    const smallBytesPerFile = smallSizeKb * 1024;
    const smallTotalBytes = smallFiles * smallBytesPerFile;
    const smallTotalMiB = smallTotalBytes / (1024 * 1024);
    const smallConcurrency = Math.max(concurrency, 8);
    const smallHashes = new Map();
    for (let i = 0; i < smallFiles; i += 1) {
      const name = `small-${String(i).padStart(4, '0')}.dat`;
      const buf = fillDeterministicBuffer(smallBytesPerFile, 5000 + i);
      fs.writeFileSync(path.join(smallDirA, name), buf);
      smallHashes.set(name, crypto.createHash('sha256').update(buf).digest('hex'));
    }

    console.log(
      `[bench-files-sync] Workload B: ${smallFiles} x ${smallSizeKb} KiB (${smallTotalMiB.toFixed(2)} MiB), concurrency=${smallConcurrency}...`
    );
    const smallUpload = await runSyncCli({
      binPath,
      serverUrl,
      folderId: smallFolderId,
      dir: smallDirA,
      tenantId,
      userId,
      chunkSize,
      concurrency: smallConcurrency,
    });
    const smallNoop = await runSyncCli({
      binPath,
      serverUrl,
      folderId: smallFolderId,
      dir: smallDirA,
      tenantId,
      userId,
      chunkSize,
      concurrency: smallConcurrency,
    });
    const smallDownload = await runSyncCli({
      binPath,
      serverUrl,
      folderId: smallFolderId,
      dir: smallDirB,
      tenantId,
      userId,
      chunkSize,
      concurrency: smallConcurrency,
    });
    verifyDirHashes(smallDirB, smallHashes);

    // Workload C: Incremental delta (5% modified small files)
    const modifiedCount = Math.max(1, Math.round(smallFiles * 0.05));
    for (let i = 0; i < modifiedCount; i += 1) {
      const name = `small-${String(i).padStart(4, '0')}.dat`;
      const buf = fillDeterministicBuffer(smallBytesPerFile, 9000 + i);
      fs.writeFileSync(path.join(smallDirA, name), buf);
      smallHashes.set(name, crypto.createHash('sha256').update(buf).digest('hex'));
    }
    console.log(
      `[bench-files-sync] Workload C: Incremental delta (${modifiedCount} modified / ${smallFiles} total)...`
    );
    const deltaPush = await runSyncCli({
      binPath,
      serverUrl,
      folderId: smallFolderId,
      dir: smallDirA,
      tenantId,
      userId,
      chunkSize,
      concurrency: smallConcurrency,
    });
    const deltaPull = await runSyncCli({
      binPath,
      serverUrl,
      folderId: smallFolderId,
      dir: smallDirB,
      tenantId,
      userId,
      chunkSize,
      concurrency: smallConcurrency,
    });
    verifyDirHashes(smallDirB, smallHashes);

    const mibPerSec = (mib, ms) => Number((mib / (ms / 1000)).toFixed(2));
    const filesPerSec = (n, ms) => Number((n / (ms / 1000)).toFixed(2));

    const rows = [
      {
        workload: `A: Large Upload (${largeFiles}x${largeSizeMb}MiB)`,
        elapsedMs: largeUpload.elapsedMs,
        throughputMiBs: mibPerSec(largeTotalMiB, largeUpload.elapsedMs),
        filesPerSec: filesPerSec(largeFiles, largeUpload.elapsedMs),
        clientPeakRssMiB: largeUpload.peakRssMiB ?? 'n/a',
        serverRssMiB: largeUpload.serverRssMiB,
      },
      {
        workload: 'A: Large No-op Resync',
        elapsedMs: largeNoop.elapsedMs,
        throughputMiBs: 'n/a',
        filesPerSec: filesPerSec(largeFiles, largeNoop.elapsedMs),
        clientPeakRssMiB: largeNoop.peakRssMiB ?? 'n/a',
        serverRssMiB: largeNoop.serverRssMiB,
      },
      {
        workload: `A: Large Download (${largeFiles}x${largeSizeMb}MiB)`,
        elapsedMs: largeDownload.elapsedMs,
        throughputMiBs: mibPerSec(largeTotalMiB, largeDownload.elapsedMs),
        filesPerSec: filesPerSec(largeFiles, largeDownload.elapsedMs),
        clientPeakRssMiB: largeDownload.peakRssMiB ?? 'n/a',
        serverRssMiB: largeDownload.serverRssMiB,
      },
      {
        workload: `B: Small Upload (${smallFiles}x${smallSizeKb}KiB)`,
        elapsedMs: smallUpload.elapsedMs,
        throughputMiBs: mibPerSec(smallTotalMiB, smallUpload.elapsedMs),
        filesPerSec: filesPerSec(smallFiles, smallUpload.elapsedMs),
        clientPeakRssMiB: smallUpload.peakRssMiB ?? 'n/a',
        serverRssMiB: smallUpload.serverRssMiB,
      },
      {
        workload: 'B: Small No-op Resync',
        elapsedMs: smallNoop.elapsedMs,
        throughputMiBs: 'n/a',
        filesPerSec: filesPerSec(smallFiles, smallNoop.elapsedMs),
        clientPeakRssMiB: smallNoop.peakRssMiB ?? 'n/a',
        serverRssMiB: smallNoop.serverRssMiB,
      },
      {
        workload: `B: Small Download (${smallFiles}x${smallSizeKb}KiB)`,
        elapsedMs: smallDownload.elapsedMs,
        throughputMiBs: mibPerSec(smallTotalMiB, smallDownload.elapsedMs),
        filesPerSec: filesPerSec(smallFiles, smallDownload.elapsedMs),
        clientPeakRssMiB: smallDownload.peakRssMiB ?? 'n/a',
        serverRssMiB: smallDownload.serverRssMiB,
      },
      {
        workload: `C: Delta Push (${modifiedCount}/${smallFiles})`,
        elapsedMs: deltaPush.elapsedMs,
        throughputMiBs: mibPerSec((modifiedCount * smallBytesPerFile) / (1024 * 1024), deltaPush.elapsedMs),
        filesPerSec: filesPerSec(modifiedCount, deltaPush.elapsedMs),
        clientPeakRssMiB: deltaPush.peakRssMiB ?? 'n/a',
        serverRssMiB: deltaPush.serverRssMiB,
      },
      {
        workload: `C: Delta Pull (${modifiedCount}/${smallFiles})`,
        elapsedMs: deltaPull.elapsedMs,
        throughputMiBs: mibPerSec((modifiedCount * smallBytesPerFile) / (1024 * 1024), deltaPull.elapsedMs),
        filesPerSec: filesPerSec(modifiedCount, deltaPull.elapsedMs),
        clientPeakRssMiB: deltaPull.peakRssMiB ?? 'n/a',
        serverRssMiB: deltaPull.serverRssMiB,
      },
    ];

    const report = {
      timestamp: new Date().toISOString(),
      environment: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        totalMemGiB: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
        binary: path.relative(repoRoot, binPath),
        chunkSizeBytes: chunkSize,
        concurrency,
        smallConcurrency,
        objectStore: 'FsSyncObjectStore (local loopback)',
      },
      sha256Integrity: 'PASS',
      rows,
    };

    console.log('\n[bench-files-sync] === Rust files-sync (--release) Benchmark Results ===');
    console.table(rows);
    console.log('[bench-files-sync] All SHA-256 integrity assertions PASSED.');

    if (jsonOut) {
      fs.mkdirSync(path.dirname(path.resolve(jsonOut)), { recursive: true });
      fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`[bench-files-sync] Wrote JSON report to ${path.resolve(jsonOut)}`);
    }
  } finally {
    if (closeServer) await closeServer().catch(() => {});
    if (dbHandle) await dbHandle.close().catch(() => {});
    if (adminPool) await adminPool.end().catch(() => {});
    if (ephemeral) runCmd('docker', ['rm', '-fv', ephemeral.containerName]);
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[bench-files-sync] Fatal error:', err);
  process.exit(1);
});
