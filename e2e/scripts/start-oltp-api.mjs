#!/usr/bin/env node
/**
 * Dedicated Enterprise OLTP API + Mock RS256 OIDC IdP launcher for Playwright E2E.
 *
 * - Reuses OLTP_PG_ADMIN_URL when set, otherwise starts an ephemeral postgres:18-alpine Docker container.
 * - Runs OLTP migrations (0001..0010 + pg-boss) and provisions non-privileged `files_app` role (`FORCE RLS`).
 * - Starts an in-process loopback Mock RS256 OIDC IdP supporting Authorization Code + PKCE S256.
 * - Starts `apps/api-oltp` HTTP server on 127.0.0.1:${E2E_OLTP_API_PORT ?? 18791} from built dist/.
 */
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

process.env.NODE_ENV ??= 'test';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');
const apiOltpDir = path.join(repoRoot, 'apps', 'api-oltp');
const apiOltpDist = path.join(apiOltpDir, 'dist');
const requireFromApiOltp = createRequire(path.join(apiOltpDir, 'package.json'));

const apiPort = Number(process.env.E2E_OLTP_API_PORT ?? 18791);
const idpPort = Number(process.env.E2E_OLTP_IDP_PORT ?? 18792);
const webPort = Number(process.env.E2E_OLTP_WEB_PORT ?? 13001);
const webOrigin = process.env.E2E_OLTP_WEB_ORIGIN ?? `http://localhost:${webPort}`;

const TENANT_ID = 'tenant-default';
const DEV_ADMIN_ID = 'dev-admin-001';
const DEV_SEC_ID = 'dev-sec-001';
const DEV_MEMBER_ID = 'dev-member-001';
const DEV_GUEST_ID = 'dev-guest-001';
const ROOT_SHARED_ID = 'root-shared-001';
const ROOT_CONF_ID = 'root-conf-001';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function base64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function buildRoleUrl(adminUrl, roleName, password) {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

function ensureBuilt() {
  const res = spawnSync('pnpm', ['--filter', '@files/api-oltp', 'build'], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (res.status !== 0) {
    throw new Error(`Failed to build @files/api-oltp (exit ${res.status})`);
  }
}

async function startMockOidcServer(issuerRef, rsaPair, rsaJwk) {
  const codes = new Map();
  let nextLoginClaims = null;

  const signIdToken = async (claims) => {
    const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'e2e-idp-key-1' }));
    const payload = base64Url(JSON.stringify(claims));
    const signingInput = `${header}.${payload}`;
    const sig = await crypto.webcrypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      rsaPair.privateKey,
      new TextEncoder().encode(signingInput)
    );
    return `${signingInput}.${base64Url(sig)}`;
  };

  const server = http.createServer((req, res) => {
    const handle = async () => {
      const reqUrl = new URL(req.url ?? '/', issuerRef.value);
      if (reqUrl.pathname === '/.well-known/openid-configuration') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            issuer: issuerRef.value,
            authorization_endpoint: `${issuerRef.value}/authorize`,
            token_endpoint: `${issuerRef.value}/token`,
            jwks_uri: `${issuerRef.value}/jwks`,
          })
        );
        return;
      }
      if (reqUrl.pathname === '/jwks') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ keys: [rsaJwk] }));
        return;
      }
      if (reqUrl.pathname === '/authorize') {
        const state = reqUrl.searchParams.get('state') ?? '';
        const nonce = reqUrl.searchParams.get('nonce') ?? '';
        const redirectUri = reqUrl.searchParams.get('redirect_uri') ?? '';
        const codeChallenge = reqUrl.searchParams.get('code_challenge') ?? '';
        const code = `code-${crypto.randomBytes(12).toString('hex')}`;
        const loginHint = reqUrl.searchParams.get('login_hint') ?? '';
        const preset = nextLoginClaims;
        nextLoginClaims = null;
        codes.set(code, {
          nonce,
          redirectUri,
          codeChallenge,
          claims:
            preset ??
            (loginHint
              ? {
                  sub: `sub-${loginHint}`,
                  email: loginHint,
                  email_verified: true,
                  name: loginHint.split('@')[0],
                }
              : {
                  sub: 'sub-dev-admin',
                  email: 'dev-admin@example.com',
                  email_verified: true,
                  name: 'Dev Admin',
                  groups: ['files-sys-admins'],
                }),
        });
        const target = new URL(redirectUri);
        target.searchParams.set('code', code);
        target.searchParams.set('state', state);
        res.writeHead(302, { Location: target.toString() });
        res.end();
        return;
      }
      if (reqUrl.pathname === '/token' && req.method === 'POST') {
        const chunks = [];
        for await (const ch of req) chunks.push(ch);
        const bodyText = Buffer.concat(chunks).toString('utf8');
        const params = new URLSearchParams(bodyText);
        const code = params.get('code') ?? '';
        const verifier = params.get('code_verifier') ?? '';
        const entry = codes.get(code);
        codes.delete(code);
        if (!entry) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        const computedChallenge = base64Url(
          crypto.createHash('sha256').update(verifier).digest()
        );
        if (computedChallenge !== entry.codeChallenge) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'PKCE mismatch' }));
          return;
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const idToken = await signIdToken({
          iss: issuerRef.value,
          aud: 'files-e2e-client',
          iat: nowSec,
          exp: nowSec + 300,
          nonce: entry.nonce,
          ...entry.claims,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            access_token: 'mock-access-token',
            token_type: 'Bearer',
            expires_in: 300,
            id_token: idToken,
          })
        );
        return;
      }
      if (reqUrl.pathname === '/__test/next-claims' && req.method === 'POST') {
        const chunks = [];
        for await (const ch of req) chunks.push(ch);
        nextLoginClaims = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    };
    void handle().catch((err) => {
      console.error('[e2e-oltp-idp] error:', err);
      res.writeHead(500);
      res.end('error');
    });
  });

  await new Promise((resolve) => server.listen(idpPort, '127.0.0.1', resolve));
  const addr = server.address();
  issuerRef.value = `http://127.0.0.1:${addr.port}`;
  return { server, issuer: issuerRef.value };
}

async function seedDatabase(db, withTenantTransaction) {
  await withTenantTransaction(db, TENANT_ID, async (tx) => {
    await tx
      .insertInto('tenants')
      .values({ id: TENANT_ID, name: 'E2E Default Tenant', slug: TENANT_ID })
      .onConflict((oc) => oc.column('id').doNothing())
      .execute();

    await tx
      .insertInto('tenant_policies')
      .values({
        tenant_id: TENANT_ID,
        sso_allowed_domains: ['example.com'],
        require_watermark_confidential: true,
        max_link_expiration_days: 30,
        trash_retention_days: 30,
      })
      .onConflict((oc) => oc.column('tenant_id').doNothing())
      .execute();

    await tx
      .insertInto('users')
      .values([
        {
          id: DEV_ADMIN_ID,
          tenant_id: TENANT_ID,
          email: 'dev-admin@example.com',
          display_name: 'Dev Admin',
          role: 'sys_admin',
          user_type: 'member',
          status: 'active',
        },
        {
          id: DEV_SEC_ID,
          tenant_id: TENANT_ID,
          email: 'dev-sec@example.com',
          display_name: 'Dev Sec',
          role: 'sec_admin',
          user_type: 'member',
          status: 'active',
        },
        {
          id: DEV_MEMBER_ID,
          tenant_id: TENANT_ID,
          email: 'dev-member@example.com',
          display_name: 'Dev Member',
          role: 'member',
          user_type: 'member',
          status: 'active',
        },
        {
          id: DEV_GUEST_ID,
          tenant_id: TENANT_ID,
          email: 'guest-partner@partner.example',
          display_name: 'External Guest Partner',
          role: 'member',
          user_type: 'guest',
          status: 'active',
        },
      ])
      .onConflict((oc) => oc.columns(['tenant_id', 'id']).doNothing())
      .execute();

    await tx
      .insertInto('folders')
      .values([
        {
          id: ROOT_SHARED_ID,
          tenant_id: TENANT_ID,
          parent_id: null,
          name: '全社共有',
          depth: 0,
          classification: 'internal',
          is_pinned: true,
          created_by: DEV_ADMIN_ID,
        },
        {
          id: ROOT_CONF_ID,
          tenant_id: TENANT_ID,
          parent_id: null,
          name: '機密プロジェクト',
          depth: 0,
          classification: 'confidential',
          is_pinned: false,
          created_by: DEV_ADMIN_ID,
        },
      ])
      .onConflict((oc) => oc.columns(['tenant_id', 'id']).doNothing())
      .execute();

    await tx
      .insertInto('folder_closures')
      .values([
        {
          tenant_id: TENANT_ID,
          ancestor_id: ROOT_SHARED_ID,
          descendant_id: ROOT_SHARED_ID,
          depth: 0,
        },
        {
          tenant_id: TENANT_ID,
          ancestor_id: ROOT_CONF_ID,
          descendant_id: ROOT_CONF_ID,
          depth: 0,
        },
      ])
      .onConflict((oc) => oc.columns(['tenant_id', 'ancestor_id', 'descendant_id']).doNothing())
      .execute();

    await tx
      .insertInto('permissions')
      .values([
        {
          id: 'perm-admin-shared',
          tenant_id: TENANT_ID,
          target_type: 'folder',
          target_id: ROOT_SHARED_ID,
          grantee_type: 'user',
          grantee_id: DEV_ADMIN_ID,
          role: 'owner',
          granted_by: DEV_ADMIN_ID,
        },
        {
          id: 'perm-admin-conf',
          tenant_id: TENANT_ID,
          target_type: 'folder',
          target_id: ROOT_CONF_ID,
          grantee_type: 'user',
          grantee_id: DEV_ADMIN_ID,
          role: 'owner',
          granted_by: DEV_ADMIN_ID,
        },
        {
          id: 'perm-member-shared',
          tenant_id: TENANT_ID,
          target_type: 'folder',
          target_id: ROOT_SHARED_ID,
          grantee_type: 'user',
          grantee_id: DEV_MEMBER_ID,
          role: 'editor',
          granted_by: DEV_ADMIN_ID,
        },
      ])
      .onConflict((oc) => oc.doNothing())
      .execute();
  });
}

async function main() {
  ensureBuilt();

  const { Pool } = requireFromApiOltp('pg');
  const { serve } = requireFromApiOltp('@hono/node-server');
  const { createOltpApp } = await import(pathToFileURL(path.join(apiOltpDist, 'app.js')).href);
  const { createOltpDb, withTenantTransaction } = await import(
    pathToFileURL(path.join(apiOltpDist, 'db', 'connection.js')).href
  );
  const { provisionAppRuntimeRole, runOltpMigrations } = await import(
    pathToFileURL(path.join(apiOltpDist, 'db', 'migrate.js')).href
  );
  const { createFsNoteAttachmentStore, createFsSyncObjectStore } = await import(
    pathToFileURL(path.join(apiOltpDist, 'repositories', 'sync-object-store.js')).href
  );

  let containerName = null;
  let adminUrl = process.env.OLTP_PG_ADMIN_URL?.trim() || '';

  if (!adminUrl) {
    const dockerCheck = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      encoding: 'utf8',
    });
    if (dockerCheck.status !== 0) {
      throw new Error(`Docker daemon is required when OLTP_PG_ADMIN_URL is unset: ${dockerCheck.stderr}`);
    }
    containerName = `files-oltp-e2e-${crypto.randomBytes(4).toString('hex')}`;
    const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
    const dbName = 'files_oltp_e2e';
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
      ],
      { encoding: 'utf8' }
    );
    if (startRes.status !== 0) {
      throw new Error(`Failed to start postgres:18-alpine: ${startRes.stderr || startRes.stdout}`);
    }
    const portRes = spawnSync('docker', ['port', containerName, '5432/tcp'], { encoding: 'utf8' });
    const match = portRes.stdout.trim().match(/:(\d+)\s*$/);
    if (!match) {
      throw new Error(`Unexpected docker port output: ${portRes.stdout}`);
    }
    adminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${match[1]}/${dbName}`;

    let ready = false;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      const probePool = new Pool({ connectionString: adminUrl, connectionTimeoutMillis: 1000 });
      try {
        await probePool.query('SELECT 1');
        ready = true;
        break;
      } catch {
        // Wait for initdb + port forwarding
      } finally {
        await probePool.end().catch(() => {});
      }
      await sleep(250);
    }
    if (!ready) {
      throw new Error('Timed out waiting for ephemeral PostgreSQL readiness');
    }
    console.log(`[e2e-oltp-api] PostgreSQL ready (${containerName})`);
  }

  const appRole = 'files_app';
  const appPassword = `app_${crypto.randomBytes(12).toString('hex')}`;
  const adminPool = new Pool({ connectionString: adminUrl });
  await runOltpMigrations(adminPool, { installPgBoss: true });
  await provisionAppRuntimeRole(adminPool, { roleName: appRole, password: appPassword });

  const dbHandle = createOltpDb(buildRoleUrl(adminUrl, appRole, appPassword), { max: 8 });
  await seedDatabase(dbHandle.db, withTenantTransaction);

  const objectStoreDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-oltp-e2e-store-'));
  const syncObjectStore = createFsSyncObjectStore(objectStoreDir);
  const noteAttachmentStore = createFsNoteAttachmentStore(
    path.join(objectStoreDir, 'note-attachments')
  );

  const rsaPair = await crypto.webcrypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const rsaJwk = {
    ...(await crypto.webcrypto.subtle.exportKey('jwk', rsaPair.publicKey)),
    kid: 'e2e-idp-key-1',
    use: 'sig',
    alg: 'RS256',
  };
  const issuerRef = { value: 'http://127.0.0.1:0' };
  const mockIdp = await startMockOidcServer(issuerRef, rsaPair, rsaJwk);

  const stateCookieKey = crypto.randomBytes(32).toString('base64');
  const app = createOltpApp({
    db: dbHandle.db,
    syncObjectStore,
    noteAttachmentStore,
    allowDevAuth: true,
    devAuthTenantId: TENANT_ID,
    oidc: {
      appOrigin: webOrigin,
      defaultTenantId: TENANT_ID,
      stateCookieKey,
      allowInsecureLocalCookies: true,
      providers: [
        {
          id: 'e2e-mock',
          provider: 'generic',
          issuer: mockIdp.issuer,
          audience: 'files-e2e-client',
          clientSecret: 'e2e-mock-secret',
          sysAdminGroups: ['files-sys-admins'],
          secAdminGroups: ['files-sec-admins'],
          allowLoopbackHttp: true,
        },
      ],
    },
  });

  const httpServer = serve({
    fetch: app.fetch,
    hostname: '127.0.0.1',
    port: apiPort,
  });

  console.log(
    `[e2e-oltp-api] listening on http://127.0.0.1:${apiPort} (mock IdP: ${mockIdp.issuer}, webOrigin: ${webOrigin})`
  );

  let shuttingDown = false;
  const cleanup = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    await new Promise((resolve) => httpServer.close(() => resolve()));
    await new Promise((resolve) => mockIdp.server.close(() => resolve()));
    await dbHandle.close().catch(() => {});
    await adminPool.end().catch(() => {});
    await fs.rm(objectStoreDir, { recursive: true, force: true }).catch(() => {});
    if (containerName) {
      spawnSync('docker', ['rm', '-fv', containerName], { stdio: 'ignore' });
    }
    process.exit(0);
  };

  process.on('SIGTERM', () => void cleanup());
  process.on('SIGINT', () => void cleanup());
}

void main().catch((err) => {
  console.error('[e2e-oltp-api] fatal:', err);
  process.exit(1);
});
