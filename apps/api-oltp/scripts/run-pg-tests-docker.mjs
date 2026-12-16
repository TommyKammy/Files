#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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

    let ready = false;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const probe = run('docker', [
        'exec',
        containerName,
        'psql',
        '-h',
        '127.0.0.1',
        '-U',
        'postgres',
        '-d',
        dbName,
        '-c',
        'SELECT 1',
      ]);
      if (probe.status === 0) {
        ready = true;
        break;
      }
      await sleep(250);
    }

    if (!ready) {
      throw new Error('Timed out waiting for ephemeral PostgreSQL readiness');
    }

    const adminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${port}/${dbName}`;
    console.log(`[test:pg:docker] PostgreSQL ready at 127.0.0.1:${port} (${containerName})`);

    const testRes = run('pnpm', ['exec', 'vitest', 'run', 'tests/pg'], {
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
