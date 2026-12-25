#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const { Client } = pg;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');

function run(cmd, args, opts = {}) {
  return spawnSync(cmd, args, {
    encoding: 'utf8',
    stdio: opts.stdio ?? 'pipe',
    cwd: opts.cwd ?? pkgDir,
    env: opts.env ?? process.env,
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
  const dockerCheck = run('docker', ['info', '--format', '{{.ServerVersion}}']);
  if (dockerCheck.status !== 0) {
    console.error('Docker daemon is required for test:pg:docker:', dockerCheck.stderr);
    process.exit(1);
  }

  const containerName = `files-oltp-pgtest-${crypto.randomBytes(4).toString('hex')}`;
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_test';

  const startRes = run('docker', [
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
    console.error('Failed to start postgres:18-alpine container:', startRes.stderr || startRes.stdout);
    process.exit(1);
  }

  try {
    const portRes = run('docker', ['port', containerName, '5432/tcp']);
    if (portRes.status !== 0) {
      throw new Error(`Failed to resolve mapped port: ${portRes.stderr}`);
    }
    const match = portRes.stdout.trim().match(/:(\d+)\s*$/);
    if (!match) {
      throw new Error(`Unexpected docker port output: ${portRes.stdout}`);
    }
    const port = match[1];
    const adminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${port}/${dbName}`;

    let ready = false;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const client = new Client({
        connectionString: adminUrl,
        connectionTimeoutMillis: 1000,
      });
      client.on('error', () => {});
      try {
        await client.connect();
        await client.query('SELECT 1');
        ready = true;
        break;
      } catch {
        // Wait for both PostgreSQL initdb/restart and host port-forwarding readiness.
      } finally {
        await client.end().catch(() => {});
      }
      await sleep(250);
    }

    if (!ready) {
      throw new Error('Timed out waiting for ephemeral PostgreSQL readiness');
    }

    console.log(`[test:pg:docker] PostgreSQL ready at 127.0.0.1:${port} (${containerName})`);

    // Ensure dist/ artifacts (e.g. dist/mcp/stdio-server.js) are freshly built from current source.
    const buildRes = run('pnpm', ['exec', 'tsc', '-p', 'tsconfig.build.json'], {
      stdio: 'inherit',
    });
    if ((buildRes.status ?? 1) !== 0) {
      process.exitCode = buildRes.status ?? 1;
      return;
    }

    const testRes = run('pnpm', ['exec', 'vitest', 'run', '--no-file-parallelism', 'tests/pg'], {
      stdio: 'inherit',
      env: {
        ...process.env,
        OLTP_PG_ADMIN_URL: adminUrl,
      },
    });
    process.exitCode = testRes.status ?? 1;
  } finally {
    run('docker', ['rm', '-fv', containerName]);
  }
}

void main().catch((err) => {
  console.error('[test:pg:docker] failed:', err);
  process.exit(1);
});
