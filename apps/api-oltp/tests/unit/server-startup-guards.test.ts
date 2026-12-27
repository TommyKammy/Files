import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Kysely } from 'kysely';
import type { OltpDatabase } from '../../src/db/types.js';

const mockDbClose = vi.fn(async () => undefined);
const mockGetQueue = vi.fn<(name: string) => Promise<{ name: string } | null>>(async (name) => ({ name }));
const mockBossStart = vi.fn(async () => undefined);
const mockBossStop = vi.fn(async () => undefined);
const mockRoleExecute = vi.fn(async () => ({
  rows: [{ current_user: 'files_app', rolsuper: false, rolbypassrls: false }],
}));

vi.mock('../../src/db/connection.js', () => ({
  createOltpDb: () => ({
    db: {
      __mockDb: true,
    } as unknown as Kysely<OltpDatabase>,
    close: mockDbClose,
  }),
}));

vi.mock('kysely', async (importOriginal) => {
  const actual = await importOriginal<typeof import('kysely')>();
  const wrappedSql = Object.assign(
    (...args: Parameters<typeof actual.sql>) => {
      const q = actual.sql(...args);
      return {
        ...q,
        execute: () => mockRoleExecute(),
      };
    },
    actual.sql
  );
  return {
    ...actual,
    sql: wrappedSql,
  };
});

vi.mock('pg-boss', () => ({
  PgBoss: class MockPgBoss {
    on() {}
    start() { return mockBossStart(); }
    stop() { return mockBossStop(); }
    getQueue(name: string) { return mockGetQueue(name); }
    async work() { return 'w-1'; }
    async offWork() {}
  },
}));

vi.mock('@hono/node-server', () => ({
  serve: vi.fn((_opts, cb) => {
    cb?.({ address: '127.0.0.1', port: 8791 });
    return { close: (done?: () => void) => done?.() };
  }),
}));

vi.mock('../../src/app.js', () => ({
  createOltpApp: () => ({ fetch: () => new Response('ok') }),
}));

vi.mock('../../src/repositories/s3-object-store.js', () => ({
  createOltpObjectStoresFromEnv: () => ({
    syncObjectStore: {},
    noteAttachmentStore: {},
  }),
}));

vi.mock('../../src/domain/ai-egress-guard.js', () => ({
  createAiModelRuntimeFromEnv: () => ({}),
}));

import { assertNonPrivilegedDbRole, startServer } from '../../src/server.js';
import { createOidcConfigFromEnv } from '../../src/domain/oidc.js';
import { OLTP_OUTBOX_QUEUE } from '../../src/outbox/outbox-service.js';
import { OLTP_CAS_GC_QUEUE } from '../../src/domain/cas.js';
import { OLTP_AI_CLASSIFY_QUEUE } from '../../src/domain/folder-ai-policy.js';
import { OLTP_RETENTION_PURGE_QUEUE } from '../../src/domain/version-retention.js';

const PRESERVED_OS_ENV_KEYS = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'TMPDIR',
  'TEMP',
  'TMP',
  'TZ',
  'LANG',
  'TERM',
  'SHELL',
  'NODE_OPTIONS',
  'PWD',
  'SHLVL',
]);

function shouldPreserveEnvKey(k: string): boolean {
  return PRESERVED_OS_ENV_KEYS.has(k) || /^(?:LC_|VITEST)/.test(k);
}

function stripDisallowedEnvKeys(env: NodeJS.ProcessEnv): void {
  for (const k of Object.keys(env)) {
    if (!shouldPreserveEnvKey(k)) {
      delete env[k];
    }
  }
}

describe('server.ts startup fail-closed guards (Issue #51 / C-12d)', () => {
  let savedEnv: Record<string, string | undefined> = {};

  beforeEach(() => {
    vi.clearAllMocks();
    savedEnv = { ...process.env };
    stripDisallowedEnvKeys(process.env);
    process.env.OLTP_DATABASE_URL = 'postgres://files_app:pw@127.0.0.1:5432/files';
    process.env.OLTP_CURSOR_SIGNING_SECRET = 'c'.repeat(32);
    process.env.OLTP_OUTBOX_WORKER_ENABLED = 'true';
    process.env.OLTP_CAS_GC_WORKER_ENABLED = 'true';
    process.env.OLTP_AI_CLASSIFY_WORKER_ENABLED = 'true';
    process.env.OLTP_RETENTION_PURGE_WORKER_ENABLED = 'true';
    mockRoleExecute.mockResolvedValue({
      rows: [{ current_user: 'files_app', rolsuper: false, rolbypassrls: false }],
    });
    mockGetQueue.mockImplementation(async (name) => ({ name }));
  });

  afterEach(() => {
    for (const k of Object.keys(process.env)) {
      if (!(k in savedEnv)) {
        delete process.env[k];
      }
    }
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it('refuses startup when OLTP_DATABASE_URL is missing', async () => {
    delete process.env.OLTP_DATABASE_URL;
    await expect(startServer()).rejects.toThrow(/OLTP_DATABASE_URL is required/);
  });

  it('rejects invalid OLTP_PORT and non-loopback OLTP_HOST without explicit opt-in', async () => {
    process.env.OLTP_PORT = '0';
    await expect(startServer()).rejects.toThrow(/Invalid OLTP_PORT/);

    process.env.OLTP_PORT = '8791';
    process.env.OLTP_HOST = '0.0.0.0';
    await expect(startServer()).rejects.toThrow(/Refusing non-loopback OLTP_HOST/);
  });

  it('requires OLTP_CURSOR_SIGNING_SECRET >= 32 chars in production', async () => {
    process.env.NODE_ENV = 'production';
    process.env.OLTP_CURSOR_SIGNING_SECRET = 'short';
    await expect(startServer()).rejects.toThrow(/OLTP_CURSOR_SIGNING_SECRET/);
  });

  it('rejects non-positive integer env values', async () => {
    process.env.OTEL_EXPORTER_OTLP_TIMEOUT_MS = '0';
    await expect(startServer()).rejects.toThrow(/Invalid positive integer env OTEL_EXPORTER_OTLP_TIMEOUT_MS/);
  });

  it('rejects partial Retraced configuration', async () => {
    process.env.RETRACED_BASE_URL = 'https://retraced.example.test';
    await expect(startServer()).rejects.toThrow(/Partial Retraced configuration/);
  });

  it('rejects partial Data Plane configuration and non-ASCII internal tokens', async () => {
    process.env.DATA_PLANE_GATEWAY_URL = 'https://dp.example.test';
    await expect(startServer()).rejects.toThrow(/Partial data plane configuration/);

    process.env.DATA_PLANE_TICKET_SECRET = 't'.repeat(32);
    process.env.DATA_PLANE_INTERNAL_TOKEN = `${'i'.repeat(31)} `;
    await expect(startServer()).rejects.toThrow(/printable ASCII/);
  });

  it('fails closed in assertNonPrivilegedDbRole when pg_roles returns no rows or privileged role', async () => {
    mockRoleExecute.mockResolvedValueOnce({ rows: [] });
    await expect(assertNonPrivilegedDbRole({} as Kysely<OltpDatabase>)).rejects.toThrow(
      /Failed to verify current PostgreSQL role/
    );

    mockRoleExecute.mockResolvedValueOnce({
      rows: [{ current_user: 'postgres', rolsuper: true, rolbypassrls: true }],
    });
    await expect(assertNonPrivilegedDbRole({} as Kysely<OltpDatabase>)).rejects.toThrow(
      /Refusing startup with privileged PostgreSQL role/
    );
  });

  it.each([
    OLTP_OUTBOX_QUEUE,
    OLTP_CAS_GC_QUEUE,
    OLTP_AI_CLASSIFY_QUEUE,
    OLTP_RETENTION_PURGE_QUEUE,
  ])('fails startup when required pg-boss queue %s is missing', async (missingQueue) => {
    mockGetQueue.mockImplementation(async (name) => (name === missingQueue ? null : { name }));
    await expect(startServer()).rejects.toThrow(
      new RegExp(`Required pg-boss queue "${missingQueue.replace(/\./g, '\\.')}" is not provisioned`)
    );
  });

  it.each([
    ['OKTA_ISSUER', 'https://okta.example.test/oauth2/default'],
    ['ENTRA_TENANT_ID', '00000000-0000-0000-0000-000000000000'],
    ['APP_ORIGIN', 'https://app.example.test'],
    ['OIDC_PROVIDERS_JSON', '[{"id":"custom"}]'],
  ])('isolates individual OIDC env var %s via allowlist', (key, value) => {
    const prev = process.env[key];
    process.env[key] = value;
    stripDisallowedEnvKeys(process.env);
    expect(process.env[key]).toBeUndefined();
    expect(createOidcConfigFromEnv(process.env)).toBeUndefined();
    if (prev !== undefined) process.env[key] = prev;
  });
});
