#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { serve } from '@hono/node-server';
import pg from 'pg';
import { createOltpApp } from '../dist/app.js';
import { createOltpDb, withTenantTransaction } from '../dist/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../dist/db/migrate.js';
import { clearOidcCachesForTests } from '../dist/domain/oidc.js';
import { createScimToken } from '../dist/repositories/scim-repository.js';
import {
  buildRoleUrl,
  parseArgValue,
  resolveDockerHostPort,
  sleep,
  waitForPgReady,
} from './lib/bench-utils.mjs';
import {
  DEFAULT_MOCK_IDP_IMAGE,
  classifyScimConformanceRun,
  extractSetCookieValues,
} from './lib/mock-idp-utils.mjs';

const { Pool } = pg;

process.env.NODE_ENV = 'test';

function runDocker(args) {
  return spawnSync('docker', args, {
    encoding: 'utf8',
    stdio: 'pipe',
    maxBuffer: 20 * 1024 * 1024,
  });
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate loopback port')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function assertCondition(cond, message) {
  if (!cond) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function startEphemeralPostgres() {
  const containerName = `files-mockidp-pg-${crypto.randomBytes(4).toString('hex')}`;
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_mockidp';
  const res = runDocker([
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
  if (res.status !== 0) {
    throw new Error(`Failed to start postgres:18-alpine: ${res.stderr || res.stdout}`);
  }
  const hostPort = resolveDockerHostPort(containerName, '5432/tcp');
  return {
    containerName,
    adminUrl: `postgres://postgres:${pgPassword}@127.0.0.1:${hostPort}/${dbName}`,
  };
}

function startMockIdpContainer({ imageRef, port, apiToken, useHostNetwork }) {
  const containerName = `files-mockidp-${crypto.randomBytes(4).toString('hex')}`;
  const baseUrl = `http://127.0.0.1:${port}`;
  const networkArgs = useHostNetwork
    ? ['--network', 'host', '-e', `MOCKIDP_ADDR=127.0.0.1:${port}`]
    : ['--add-host=host.docker.internal:host-gateway', '-p', `127.0.0.1:${port}:7070`];
  const res = runDocker([
    'run',
    '-d',
    '--rm',
    '--name',
    containerName,
    ...networkArgs,
    '-e',
    `MOCKIDP_BASE_URL=${baseUrl}`,
    '-e',
    'MOCKIDP_DATA=',
    '-e',
    `MOCKIDP_API_TOKEN=${apiToken}`,
    imageRef,
  ]);
  if (res.status !== 0) {
    throw new Error(`Failed to start mock-idp (${imageRef}): ${res.stderr || res.stdout}`);
  }
  return { containerName, baseUrl };
}

async function waitForMockIdpReady(baseUrl, apiToken, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/api/info`, {
        headers: { Authorization: `Bearer ${apiToken}` },
      });
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // Container still booting.
    }
    await sleep(250);
  }
  throw new Error(`Timed out waiting for mock-idp readiness at ${baseUrl}`);
}

async function mockIdpApi(baseUrl, apiToken, method, urlPath, body) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${apiToken}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { raw: text };
  }
  if (!res.ok) {
    throw new Error(
      `mock-idp API ${method} ${urlPath} failed (HTTP ${res.status}): ${text.slice(0, 400)}`
    );
  }
  return parsed;
}

async function startNodeServer(app, port) {
  return new Promise((resolve, reject) => {
    const server = serve(
      {
        fetch: app.fetch,
        hostname: '127.0.0.1',
        port,
      },
      () => resolve(server)
    );
    server.on('error', reject);
  });
}

async function closeNodeServer(server) {
  if (!server) return;
  await new Promise((resolve) => server.close(() => resolve()));
}

async function runOidcFlow({ appOrigin, idp, tenantId, returnTo = '/workspace' }) {
  const loginRes = await fetch(
    `${appOrigin}/auth/login?idp=${encodeURIComponent(idp)}&tenant=${encodeURIComponent(
      tenantId
    )}&returnTo=${encodeURIComponent(returnTo)}`,
    { redirect: 'manual' }
  );
  if (loginRes.status !== 302) {
    const text = await loginRes.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { step: 'login', status: loginRes.status, json, cookies: new Map(), location: null };
  }

  const loginCookies = extractSetCookieValues(loginRes.headers);
  const oidcStateCookie = loginCookies.get('files_oidc_local');
  assertCondition(Boolean(oidcStateCookie), 'Missing files_oidc_local cookie on /auth/login');

  const authorizeUrl = loginRes.headers.get('location');
  assertCondition(Boolean(authorizeUrl), 'Missing Location header on /auth/login');

  const authRes = await fetch(authorizeUrl, { redirect: 'manual' });
  assertCondition(
    authRes.status === 302,
    `Expected 302 from mock-idp authorize (${authorizeUrl}), got ${authRes.status}`
  );
  const callbackUrl = authRes.headers.get('location');
  assertCondition(Boolean(callbackUrl), 'Missing Location header from mock-idp authorize');

  const callbackRes = await fetch(callbackUrl, {
    redirect: 'manual',
    headers: {
      Cookie: `files_oidc_local=${encodeURIComponent(oidcStateCookie)}`,
    },
  });
  const callbackCookies = extractSetCookieValues(callbackRes.headers);
  const location = callbackRes.headers.get('location');
  let json = null;
  if (callbackRes.status !== 302) {
    const text = await callbackRes.text();
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
  }
  return {
    step: 'callback',
    status: callbackRes.status,
    json,
    cookies: callbackCookies,
    location,
  };
}

async function fetchAuthMe(appOrigin, sessionToken) {
  const res = await fetch(`${appOrigin}/api/auth/me`, {
    headers: {
      Cookie: `files_session_local=${encodeURIComponent(sessionToken)}`,
    },
  });
  const json = await res.json().catch(() => null);
  return { status: res.status, json };
}

async function main() {
  const jsonOutPath = parseArgValue(process.argv, '--json=', null);
  const imageRef =
    parseArgValue(process.argv, '--image=', null) ??
    process.env.MOCK_IDP_IMAGE ??
    DEFAULT_MOCK_IDP_IMAGE;
  const externalPgUrl = parseArgValue(process.argv, '--pg-url=', null);
  const keepContainers = process.argv.slice(2).includes('--keep-containers');

  const dockerCheck = runDocker(['info', '--format', '{{.ServerVersion}}']);
  if (dockerCheck.status !== 0) {
    throw new Error(`Docker daemon is required: ${dockerCheck.stderr || dockerCheck.stdout}`);
  }

  const startedAt = performance.now();
  const report = {
    timestamp: new Date().toISOString(),
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      dockerVersion: dockerCheck.stdout.trim(),
      mockIdpImage: imageRef,
    },
    suites: {},
    overallOk: false,
  };

  let pgContainerName = null;
  let mockIdpContainerName = null;
  let adminPool = null;
  let dbHandle = null;
  let apiServer = null;

  let primaryError = null;
  try {
    clearOidcCachesForTests();

    let adminUrl = externalPgUrl;
    if (!adminUrl) {
      const pgInfo = startEphemeralPostgres();
      pgContainerName = pgInfo.containerName;
      adminUrl = pgInfo.adminUrl;
    }

    const [mockIdpPort, apiPort] = await Promise.all([getFreePort(), getFreePort()]);
    const mockApiToken = `mockidp_${crypto.randomBytes(16).toString('hex')}`;
    const useHostNetwork = process.platform === 'linux';
    const appOrigin = `http://127.0.0.1:${apiPort}`;
    const dockerScimBaseUrl = useHostNetwork
      ? `http://127.0.0.1:${apiPort}/scim/v2`
      : `http://host.docker.internal:${apiPort}/scim/v2`;

    const mockInfo = startMockIdpContainer({
      imageRef,
      port: mockIdpPort,
      apiToken: mockApiToken,
      useHostNetwork,
    });
    mockIdpContainerName = mockInfo.containerName;
    const mockBaseUrl = mockInfo.baseUrl;

    await Promise.all([
      waitForPgReady(adminUrl),
      waitForMockIdpReady(mockBaseUrl, mockApiToken),
    ]);

    const serverInfo = await mockIdpApi(mockBaseUrl, mockApiToken, 'GET', '/api/info');
    report.environment.mockIdpVersion = serverInfo?.version ?? 'unknown';

    // Migrate PG and provision non-superuser runtime role (FORCE RLS enforced).
    adminPool = new Pool({ connectionString: adminUrl });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    const appRole = 'files_app_mockidp';
    const appPassword = `app_${crypto.randomBytes(12).toString('hex')}`;
    await provisionAppRuntimeRole(adminPool, { roleName: appRole, password: appPassword });
    dbHandle = createOltpDb(buildRoleUrl(adminUrl, appRole, appPassword), { max: 12 });

    // Configure Okta & Entra tenants on mock-idp.
    const oktaGroup = await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/groups', {
      name: 'Files-SysAdmins',
      members: [],
    });
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/users', {
      userName: 'okta-admin@acme.example',
      email: 'okta-admin@acme.example',
      emailVerified: true,
      givenName: 'Okta',
      familyName: 'Admin',
      department: 'Platform',
      groups: [oktaGroup.id],
    });
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/users', {
      userName: 'okta-member@acme.example',
      email: 'okta-member@acme.example',
      emailVerified: true,
      givenName: 'Okta',
      familyName: 'Member',
      department: 'Sales',
      groups: [],
    });
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/users', {
      userName: 'unverified-link@acme.example',
      email: 'unverified-link@acme.example',
      emailVerified: true,
      givenName: 'Unverified',
      familyName: 'User',
      groups: [],
    });
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/users', {
      userName: 'noemail-user',
      email: 'noemail-user@acme.example',
      emailVerified: true,
      givenName: 'No',
      familyName: 'Email',
      groups: [],
    });
    const oktaApp = await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/apps', {
      type: 'oidc',
      name: 'Files OLTP Okta',
      redirectUris: [`${appOrigin}/auth/callback`],
      requirePkce: true,
      groupsClaim: true,
      public: false,
    });

    const entraTenant = await mockIdpApi(mockBaseUrl, mockApiToken, 'GET', '/api/tenants/entra');
    const entraGroup = await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/entra/groups', {
      name: 'Entra-Files-Admins',
      members: [],
    });
    const entraAdminUser = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      '/api/tenants/entra/users',
      {
        userName: 'entra-admin@contoso.example',
        email: 'entra-admin@contoso.example',
        givenName: 'Entra',
        familyName: 'Admin',
        department: 'Security',
        groups: [entraGroup.id],
      }
    );
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/entra/users', {
      userName: 'preseeded-entra@contoso.example',
      email: 'preseeded-entra@contoso.example',
      givenName: 'Pre',
      familyName: 'Seeded',
      groups: [],
    });
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/entra/users', {
      userName: 'entra-jit-unverified@contoso.example',
      email: 'entra-jit-unverified@contoso.example',
      givenName: 'Jit',
      familyName: 'Unverified',
      groups: [],
    });
    const entraScimUser = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      '/api/tenants/entra/users',
      {
        userName: 'entra-scim@contoso.example',
        email: 'entra-scim@contoso.example',
        givenName: 'Entra',
        familyName: 'Scim',
        department: 'Ops',
        groups: [],
      }
    );
    const entraApp = await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/entra/apps', {
      type: 'oidc',
      name: 'Files OLTP Entra',
      redirectUris: [`${appOrigin}/auth/callback`],
      requirePkce: true,
      groupsClaim: true,
      public: false,
    });

    const oktaIssuer = `${mockBaseUrl}/t/okta`;
    const entraIssuer = `${mockBaseUrl}/t/entra`;
    const tenantOkta = 'tenant-okta';
    const tenantEntra = 'tenant-entra';

    // Seed PostgreSQL tenants, policies, bootstrap sys_admins, and pre-existing unlinked accounts.
    const bootstrapOktaAdmin = {
      id: 'u-boot-okta-admin',
      tenantId: tenantOkta,
      email: 'bootstrap@acme.example',
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };
    const bootstrapEntraAdmin = {
      id: 'u-boot-entra-admin',
      tenantId: tenantEntra,
      email: 'bootstrap@contoso.example',
      role: 'sys_admin',
      userType: 'member',
      status: 'active',
    };

    await withTenantTransaction(dbHandle.db, tenantOkta, async (tx) => {
      await tx.insertInto('tenants').values({ id: tenantOkta, name: 'Okta Tenant', slug: tenantOkta }).execute();
      await tx
        .insertInto('tenant_policies')
        .values({ tenant_id: tenantOkta, sso_allowed_domains: ['acme.example'] })
        .execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: bootstrapOktaAdmin.id,
            tenant_id: tenantOkta,
            email: bootstrapOktaAdmin.email,
            display_name: 'Bootstrap Okta Admin',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          },
          {
            id: 'u-preseeded-okta-unverified',
            tenant_id: tenantOkta,
            email: 'unverified-link@acme.example',
            display_name: 'Preseeded Unverified User',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
        ])
        .execute();
    });

    await withTenantTransaction(dbHandle.db, tenantEntra, async (tx) => {
      await tx
        .insertInto('tenants')
        .values({ id: tenantEntra, name: 'Entra Tenant', slug: tenantEntra })
        .execute();
      await tx
        .insertInto('tenant_policies')
        .values({ tenant_id: tenantEntra, sso_allowed_domains: ['contoso.example'] })
        .execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: bootstrapEntraAdmin.id,
            tenant_id: tenantEntra,
            email: bootstrapEntraAdmin.email,
            display_name: 'Bootstrap Entra Admin',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          },
          {
            id: 'u-preseeded-entra',
            tenant_id: tenantEntra,
            email: 'preseeded-entra@contoso.example',
            display_name: 'Preseeded Entra User',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
          {
            id: 'u-bound-entra-admin',
            tenant_id: tenantEntra,
            idp_issuer: entraIssuer,
            external_idp_id: entraAdminUser.id,
            email: 'entra-admin@contoso.example',
            display_name: 'Entra Admin',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
          {
            id: 'u-bound-entra-scim',
            tenant_id: tenantEntra,
            idp_issuer: entraIssuer,
            external_idp_id: entraScimUser.id,
            email: 'entra-scim@contoso.example',
            display_name: 'Entra Scim',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
        ])
        .execute();
    });

    const oktaScimIssued = await createScimToken(dbHandle.db, bootstrapOktaAdmin, {
      name: 'mock-idp okta scim',
      idpIssuer: oktaIssuer,
    });
    const entraScimIssued = await createScimToken(dbHandle.db, bootstrapEntraAdmin, {
      name: 'mock-idp entra scim',
      idpIssuer: entraIssuer,
    });

    const app = createOltpApp({
      db: dbHandle.db,
      allowDevAuth: false,
      oidc: {
        appOrigin,
        stateCookieKey: `mockidp_state_key_${crypto.randomBytes(24).toString('hex')}`,
        defaultTenantId: tenantOkta,
        allowInsecureLocalCookies: true,
        sessionTtlSeconds: 3600,
        providers: [
          {
            id: 'okta',
            provider: 'okta',
            issuer: oktaIssuer,
            audience: oktaApp.clientId,
            clientSecret: oktaApp.clientSecret,
            tenantId: tenantOkta,
            sysAdminGroups: ['Files-SysAdmins'],
            allowLoopbackHttp: true,
          },
          {
            id: 'entra',
            provider: 'entra_id',
            issuer: entraIssuer,
            audience: entraApp.clientId,
            clientSecret: entraApp.clientSecret,
            expectedEntraTenantId: entraTenant.externalId,
            tenantId: tenantEntra,
            sysAdminGroups: [entraGroup.id],
            allowLoopbackHttp: true,
          },
        ],
      },
    });
    apiServer = await startNodeServer(app, apiPort);

    const oktaTarget = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      '/api/tenants/okta/scim-targets',
      {
        name: 'Files OLTP Okta SCIM',
        baseUrl: dockerScimBaseUrl,
        token: oktaScimIssued.token,
        flavor: 'okta',
        autoPush: false,
      }
    );
    const entraTarget = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      '/api/tenants/entra/scim-targets',
      {
        name: 'Files OLTP Entra SCIM',
        baseUrl: dockerScimBaseUrl,
        token: entraScimIssued.token,
        flavor: 'entra',
        autoPush: false,
      }
    );

    const setSims = (tenant, body) =>
      mockIdpApi(mockBaseUrl, mockApiToken, 'PATCH', `/api/tenants/${tenant}/simulations`, body);
    const resetSims = (tenant) =>
      mockIdpApi(mockBaseUrl, mockApiToken, 'DELETE', `/api/tenants/${tenant}/simulations`);

    // -----------------------------------------------------------------------
    // Suite 1: Okta OIDC PKCE full flow, group role mapping, tenant boundary, logout
    // -----------------------------------------------------------------------
    console.log('[verify-mock-idp] Suite 1: Okta OIDC PKCE flow...');
    await setSims('okta', { autoLogin: 'okta-admin@acme.example', once: false });
    const oktaLogin = await runOidcFlow({ appOrigin, idp: 'okta', tenantId: tenantOkta });
    assertCondition(oktaLogin.status === 302, `Expected 302 on Okta login, got ${oktaLogin.status}`);
    assertCondition(
      oktaLogin.location === `${appOrigin}/workspace`,
      `Unexpected Okta redirect Location: ${oktaLogin.location}`
    );
    const oktaSessionToken = oktaLogin.cookies.get('files_session_local');
    assertCondition(Boolean(oktaSessionToken), 'Missing files_session_local cookie');
    const oktaMe = await fetchAuthMe(appOrigin, oktaSessionToken);
    assertCondition(oktaMe.status === 200, `Expected 200 on /api/auth/me, got ${oktaMe.status}`);
    assertCondition(
      oktaMe.json?.user?.role === 'sys_admin' && oktaMe.json?.user?.tenantId === tenantOkta,
      `Unexpected Okta /api/auth/me user: ${JSON.stringify(oktaMe.json)}`
    );

    const crossTenantLogin = await runOidcFlow({ appOrigin, idp: 'okta', tenantId: tenantEntra });
    assertCondition(
      crossTenantLogin.status === 403 && crossTenantLogin.json?.code === 'OIDC_TENANT_NOT_ALLOWED',
      `Expected 403 OIDC_TENANT_NOT_ALLOWED, got ${crossTenantLogin.status} ${JSON.stringify(crossTenantLogin.json)}`
    );

    const logoutRes = await fetch(`${appOrigin}/auth/logout`, {
      method: 'POST',
      headers: {
        Origin: appOrigin,
        Cookie: `files_session_local=${encodeURIComponent(oktaSessionToken)}`,
      },
    });
    assertCondition(logoutRes.status === 200, `Expected 200 on logout, got ${logoutRes.status}`);
    const afterLogoutMe = await fetchAuthMe(appOrigin, oktaSessionToken);
    assertCondition(
      afterLogoutMe.status === 401,
      `Expected 401 after logout, got ${afterLogoutMe.status}`
    );
    report.suites.suite1_okta_oidc = {
      status: 'PASS',
      checks: [
        'okta_pkce_login_302_workspace',
        'okta_groups_claim_sys_admin',
        'okta_cross_tenant_denied_403',
        'okta_logout_revokes_session_401',
      ],
    };

    // -----------------------------------------------------------------------
    // Suite 2: Okta JWKS key rotation + 12 OIDC fault injections
    // -----------------------------------------------------------------------
    console.log('[verify-mock-idp] Suite 2: Okta JWKS rotation & 12 OIDC faults...');
    await mockIdpApi(mockBaseUrl, mockApiToken, 'POST', '/api/tenants/okta/rotate-keys');
    await setSims('okta', { autoLogin: 'okta-admin@acme.example', once: false });
    const rotatedLogin = await runOidcFlow({ appOrigin, idp: 'okta', tenantId: tenantOkta });
    assertCondition(
      rotatedLogin.status === 302 && rotatedLogin.cookies.has('files_session_local'),
      `Expected login to succeed after JWKS key rotation, got ${rotatedLogin.status} ${JSON.stringify(rotatedLogin.json)}`
    );

    const faultCases = [
      {
        name: 'oidcExpired',
        sim: { autoLogin: 'okta-admin@acme.example', oidcExpired: true },
        expectedStatus: 401,
        expectedCodes: ['TOKEN_EXPIRED'],
      },
      {
        name: 'oidcWrongIssuer',
        sim: { autoLogin: 'okta-admin@acme.example', oidcWrongIssuer: true },
        expectedStatus: 401,
        expectedCodes: ['UNTRUSTED_ISSUER'],
      },
      {
        name: 'oidcWrongAudience',
        sim: { autoLogin: 'okta-admin@acme.example', oidcWrongAudience: true },
        expectedStatus: 401,
        expectedCodes: ['INVALID_AUDIENCE'],
      },
      {
        name: 'oidcBadSignature',
        sim: { autoLogin: 'okta-admin@acme.example', oidcBadSignature: true },
        expectedStatus: 401,
        expectedCodes: ['INVALID_SIGNATURE'],
      },
      {
        name: 'oidcAlgNone',
        sim: { autoLogin: 'okta-admin@acme.example', oidcAlgNone: true },
        expectedStatus: 401,
        expectedCodes: ['MISSING_KID', 'UNSUPPORTED_ALG'],
      },
      {
        name: 'oidcUnknownKid',
        sim: { autoLogin: 'okta-admin@acme.example', oidcUnknownKid: true },
        expectedStatus: 401,
        expectedCodes: ['KEY_NOT_FOUND'],
      },
      {
        name: 'oidcWrongNonce',
        sim: { autoLogin: 'okta-admin@acme.example', oidcWrongNonce: true },
        expectedStatus: 401,
        expectedCodes: ['INVALID_NONCE'],
      },
      {
        name: 'oidcWrongState',
        sim: { autoLogin: 'okta-admin@acme.example', oidcWrongState: true },
        expectedStatus: 400,
        expectedCodes: ['INVALID_OIDC_STATE'],
      },
      {
        name: 'oidcEmailUnverified',
        sim: { autoLogin: 'unverified-link@acme.example', oidcEmailUnverified: true },
        expectedStatus: 409,
        expectedCodes: ['ACCOUNT_LINK_CONFLICT'],
      },
      {
        name: 'oidcMissingEmail',
        sim: { autoLogin: 'noemail-user', oidcMissingEmail: true },
        expectedStatus: 401,
        expectedCodes: ['MISSING_EMAIL'],
      },
      {
        name: 'tokenError',
        sim: { autoLogin: 'okta-admin@acme.example', tokenError: 'invalid_grant' },
        expectedStatus: 401,
        expectedCodes: ['TOKEN_EXCHANGE_FAILED'],
      },
      {
        name: 'authError',
        sim: { autoLogin: 'okta-admin@acme.example', authError: 'access_denied' },
        expectedStatus: 401,
        expectedCodes: ['access_denied'],
      },
    ];

    const faultResults = [];
    for (const fc of faultCases) {
      await resetSims('okta');
      await setSims('okta', { ...fc.sim, once: false });
      const res = await runOidcFlow({ appOrigin, idp: 'okta', tenantId: tenantOkta });
      const actualCode = res.json?.code ?? null;
      assertCondition(
        res.status === fc.expectedStatus && fc.expectedCodes.includes(actualCode),
        `Fault ${fc.name}: expected HTTP ${fc.expectedStatus} code in ${JSON.stringify(
          fc.expectedCodes
        )}, got HTTP ${res.status} code=${actualCode} body=${JSON.stringify(res.json)}`
      );
      faultResults.push({ fault: fc.name, status: res.status, code: actualCode, result: 'PASS' });
      await resetSims('okta');
    }

    report.suites.suite2_okta_rotation_and_faults = {
      status: 'PASS',
      jwksKeyRotation: 'PASS',
      faultsPassed: faultResults.length,
      faultResults,
    };

    // -----------------------------------------------------------------------
    // Suite 3: Entra ID quirks (nOAuth block, unverified JIT block, oid+tid binding, GUID groups)
    // -----------------------------------------------------------------------
    console.log('[verify-mock-idp] Suite 3: Entra ID OIDC quirks...');
    await setSims('entra', { autoLogin: 'preseeded-entra@contoso.example', once: false });
    const entraNoAuth = await runOidcFlow({ appOrigin, idp: 'entra', tenantId: tenantEntra });
    assertCondition(
      entraNoAuth.status === 409 && entraNoAuth.json?.code === 'ACCOUNT_LINK_CONFLICT',
      `Expected Entra nOAuth protection (409 ACCOUNT_LINK_CONFLICT), got ${entraNoAuth.status} ${JSON.stringify(entraNoAuth.json)}`
    );

    await setSims('entra', { autoLogin: 'entra-jit-unverified@contoso.example', once: false });
    const entraUnverifiedJit = await runOidcFlow({ appOrigin, idp: 'entra', tenantId: tenantEntra });
    assertCondition(
      entraUnverifiedJit.status === 403 && entraUnverifiedJit.json?.code === 'EMAIL_NOT_VERIFIED',
      `Expected Entra unverified JIT fail-closed (403 EMAIL_NOT_VERIFIED), got ${entraUnverifiedJit.status} ${JSON.stringify(entraUnverifiedJit.json)}`
    );

    await setSims('entra', { autoLogin: 'entra-admin@contoso.example', once: false });
    const entraAdminLogin = await runOidcFlow({ appOrigin, idp: 'entra', tenantId: tenantEntra });
    assertCondition(
      entraAdminLogin.status === 302,
      `Expected 302 on pre-bound Entra admin login, got ${entraAdminLogin.status} ${JSON.stringify(entraAdminLogin.json)}`
    );
    const entraAdminToken = entraAdminLogin.cookies.get('files_session_local');
    const entraAdminMe = await fetchAuthMe(appOrigin, entraAdminToken);
    assertCondition(
      entraAdminMe.status === 200 && entraAdminMe.json?.user?.role === 'sys_admin',
      `Expected Entra admin sys_admin via GUID group, got ${JSON.stringify(entraAdminMe.json)}`
    );

    const entraDbUser = await withTenantTransaction(dbHandle.db, tenantEntra, async (tx) =>
      tx
        .selectFrom('users')
        .select(['id', 'external_idp_id', 'idp_issuer', 'email'])
        .where('tenant_id', '=', tenantEntra)
        .where('email', '=', 'entra-admin@contoso.example')
        .executeTakeFirst()
    );
    assertCondition(
      entraDbUser?.external_idp_id === entraAdminUser.id && entraDbUser?.idp_issuer === entraIssuer,
      `Expected Entra external_idp_id to equal oid (${entraAdminUser.id}), got ${JSON.stringify(entraDbUser)}`
    );
    await resetSims('entra');

    report.suites.suite3_entra_oidc = {
      status: 'PASS',
      nOAuthBlocked: { status: entraNoAuth.status, code: entraNoAuth.json?.code },
      unverifiedJitBlocked: {
        status: entraUnverifiedJit.status,
        code: entraUnverifiedJit.json?.code,
      },
      guidGroupRole: entraAdminMe.json?.user?.role,
      externalIdpIdMatchesOid: true,
    };

    // -----------------------------------------------------------------------
    // Suite 4: SCIM 2.0 Outbound Push (Okta & Entra dialects) + instant revocation
    // -----------------------------------------------------------------------
    console.log('[verify-mock-idp] Suite 4: SCIM 2.0 outbound push (Okta & Entra)...');
    const oktaScimTest = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/okta/scim-targets/${oktaTarget.id}/test`
    );
    assertCondition(
      oktaScimTest.failed === 0,
      `Okta SCIM test failed: ${JSON.stringify(oktaScimTest)}`
    );

    const oktaPushUser = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/okta/scim-targets/${oktaTarget.id}/push`,
      { kind: 'user', id: 'okta-member@acme.example', action: 'upsert' }
    );
    assertCondition(
      oktaPushUser.failed === 0,
      `Okta SCIM user upsert failed: ${JSON.stringify(oktaPushUser)}`
    );

    await setSims('okta', { autoLogin: 'okta-member@acme.example', once: false });
    const oktaMemberLogin = await runOidcFlow({ appOrigin, idp: 'okta', tenantId: tenantOkta });
    assertCondition(
      oktaMemberLogin.status === 302,
      `Expected 302 on Okta member login, got ${oktaMemberLogin.status} ${JSON.stringify(oktaMemberLogin.json)}`
    );
    const oktaMemberToken = oktaMemberLogin.cookies.get('files_session_local');
    const oktaMemberMeBefore = await fetchAuthMe(appOrigin, oktaMemberToken);
    assertCondition(
      oktaMemberMeBefore.status === 200,
      `Expected 200 for Okta member before deactivate, got ${oktaMemberMeBefore.status}`
    );

    const oktaDeactivate = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/okta/scim-targets/${oktaTarget.id}/push`,
      { kind: 'user', id: 'okta-member@acme.example', action: 'deactivate' }
    );
    assertCondition(
      oktaDeactivate.failed === 0,
      `Okta SCIM deactivate failed: ${JSON.stringify(oktaDeactivate)}`
    );
    const oktaMemberMeAfter = await fetchAuthMe(appOrigin, oktaMemberToken);
    assertCondition(
      oktaMemberMeAfter.status === 401,
      `Expected 401 immediately after Okta SCIM deactivate, got ${oktaMemberMeAfter.status}`
    );
    const oktaSuspendRow = await withTenantTransaction(dbHandle.db, tenantOkta, async (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['action', 'entity_id'])
        .where('tenant_id', '=', tenantOkta)
        .where('action', '=', 'user.suspended')
        .where('entity_id', '=', oktaMemberMeBefore.json.user.id)
        .executeTakeFirst()
    );
    assertCondition(Boolean(oktaSuspendRow), 'Missing sync_changes user.suspended for Okta user');

    const oktaPushGroup = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/okta/scim-targets/${oktaTarget.id}/push`,
      { kind: 'group', id: oktaGroup.id, action: 'upsert' }
    );
    assertCondition(
      oktaPushGroup.failed === 0,
      `Okta SCIM group upsert failed: ${JSON.stringify(oktaPushGroup)}`
    );
    await resetSims('okta');

    // Entra SCIM test (random-filter probe) + OIDC login -> SCIM upsert -> deactivate ("Replace" + "False")
    const entraScimTest = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/entra/scim-targets/${entraTarget.id}/test`
    );
    assertCondition(
      entraScimTest.failed === 0,
      `Entra SCIM test failed: ${JSON.stringify(entraScimTest)}`
    );

    await setSims('entra', { autoLogin: 'entra-scim@contoso.example', once: false });
    const entraScimLogin = await runOidcFlow({ appOrigin, idp: 'entra', tenantId: tenantEntra });
    assertCondition(
      entraScimLogin.status === 302,
      `Expected 302 on Entra SCIM test user login, got ${entraScimLogin.status} ${JSON.stringify(entraScimLogin.json)}`
    );
    const entraScimToken = entraScimLogin.cookies.get('files_session_local');
    const entraScimMeBefore = await fetchAuthMe(appOrigin, entraScimToken);
    assertCondition(
      entraScimMeBefore.status === 200,
      `Expected 200 for Entra user before deactivate, got ${entraScimMeBefore.status}`
    );

    const entraPushUser = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/entra/scim-targets/${entraTarget.id}/push`,
      { kind: 'user', id: 'entra-scim@contoso.example', action: 'upsert' }
    );
    assertCondition(
      entraPushUser.failed === 0,
      `Entra SCIM user upsert failed: ${JSON.stringify(entraPushUser)}`
    );

    const entraScimDbUser = await withTenantTransaction(dbHandle.db, tenantEntra, async (tx) =>
      tx
        .selectFrom('users')
        .select(['id', 'external_idp_id'])
        .where('tenant_id', '=', tenantEntra)
        .where('id', '=', 'u-bound-entra-scim')
        .executeTakeFirst()
    );
    assertCondition(
      entraScimDbUser?.external_idp_id === entraScimUser.id,
      `Expected Entra SCIM PATCH upsert to preserve oid (${entraScimUser.id}), got ${JSON.stringify(entraScimDbUser)}`
    );

    const entraDeactivate = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/entra/scim-targets/${entraTarget.id}/push`,
      { kind: 'user', id: 'entra-scim@contoso.example', action: 'deactivate' }
    );
    assertCondition(
      entraDeactivate.failed === 0,
      `Entra SCIM deactivate failed: ${JSON.stringify(entraDeactivate)}`
    );
    const entraScimMeAfter = await fetchAuthMe(appOrigin, entraScimToken);
    assertCondition(
      entraScimMeAfter.status === 401,
      `Expected 401 immediately after Entra SCIM deactivate, got ${entraScimMeAfter.status}`
    );
    const entraSuspendRow = await withTenantTransaction(dbHandle.db, tenantEntra, async (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['action', 'entity_id'])
        .where('tenant_id', '=', tenantEntra)
        .where('action', '=', 'user.suspended')
        .where('entity_id', '=', entraScimMeBefore.json.user.id)
        .executeTakeFirst()
    );
    assertCondition(Boolean(entraSuspendRow), 'Missing sync_changes user.suspended for Entra user');

    const entraPushGroup = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/entra/scim-targets/${entraTarget.id}/push`,
      { kind: 'group', id: entraGroup.id, action: 'upsert' }
    );
    assertCondition(
      entraPushGroup.failed === 0,
      `Entra SCIM group upsert failed: ${JSON.stringify(entraPushGroup)}`
    );
    await resetSims('entra');

    report.suites.suite4_scim_outbound = {
      status: 'PASS',
      okta: {
        testFailed: oktaScimTest.failed,
        userUpsertFailed: oktaPushUser.failed,
        deactivateFailed: oktaDeactivate.failed,
        sessionStatusAfterDeactivate: oktaMemberMeAfter.status,
        syncUserSuspendedRecorded: true,
        groupUpsertFailed: oktaPushGroup.failed,
      },
      entra: {
        testFailed: entraScimTest.failed,
        userUpsertFailed: entraPushUser.failed,
        externalIdpIdPreservedAsOid: true,
        deactivateFailed: entraDeactivate.failed,
        sessionStatusAfterDeactivate: entraScimMeAfter.status,
        syncUserSuspendedRecorded: true,
        groupUpsertFailed: entraPushGroup.failed,
      },
    };

    // -----------------------------------------------------------------------
    // Suite 5: Built-in SCIM 2.0 Conformance Suite (Okta & Entra flavors)
    // -----------------------------------------------------------------------
    console.log('[verify-mock-idp] Suite 5: SCIM 2.0 Conformance Suite (Okta & Entra)...');
    const oktaConfRun = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/okta/scim-targets/${oktaTarget.id}/conformance`,
      { flavor: 'okta' }
    );
    const entraConfRun = await mockIdpApi(
      mockBaseUrl,
      mockApiToken,
      'POST',
      `/api/tenants/entra/scim-targets/${entraTarget.id}/conformance`,
      { flavor: 'entra' }
    );
    const oktaConf = classifyScimConformanceRun(oktaConfRun);
    const entraConf = classifyScimConformanceRun(entraConfRun);

    report.suites.suite5_scim_conformance = {
      status: oktaConf.ok && entraConf.ok ? 'PASS' : 'FAIL',
      okta: {
        ok: oktaConf.ok,
        totalChecks: oktaConf.totalChecks,
        passed: oktaConf.passedChecks.length,
        warned: oktaConf.warnedChecks.length,
        knownGapFailures: oktaConf.knownGapFailures.map((c) => ({
          name: c.name,
          detail: c.detail,
        })),
        unexpectedFailures: oktaConf.unexpectedFailures.map((c) => ({
          name: c.name,
          detail: c.detail,
        })),
        checks: oktaConfRun.checks ?? [],
      },
      entra: {
        ok: entraConf.ok,
        totalChecks: entraConf.totalChecks,
        passed: entraConf.passedChecks.length,
        warned: entraConf.warnedChecks.length,
        knownGapFailures: entraConf.knownGapFailures.map((c) => ({
          name: c.name,
          detail: c.detail,
        })),
        unexpectedFailures: entraConf.unexpectedFailures.map((c) => ({
          name: c.name,
          detail: c.detail,
        })),
        checks: entraConfRun.checks ?? [],
      },
    };

    if (!oktaConf.ok || !entraConf.ok) {
      throw new Error(
        `Unexpected SCIM conformance failure: okta=${JSON.stringify(
          oktaConf.unexpectedFailures
        )} entra=${JSON.stringify(entraConf.unexpectedFailures)}`
      );
    }

    report.elapsedMs = Math.round(performance.now() - startedAt);
    report.overallOk = true;

    console.log('\n=== mock-idp Verification Summary ===');
    console.log(`Image: ${imageRef} (version ${report.environment.mockIdpVersion})`);
    console.log(`Suite 1 (Okta OIDC PKCE): PASS`);
    console.log(
      `Suite 2 (Okta JWKS rotation + ${faultResults.length} faults): PASS`
    );
    console.log(`Suite 3 (Entra ID OIDC quirks): PASS`);
    console.log(`Suite 4 (SCIM Outbound Okta & Entra + instant revoke): PASS`);
    console.log(
      `Suite 5 (SCIM Conformance): PASS (Okta ${oktaConf.passedChecks.length}/${oktaConf.totalChecks} pass, ${oktaConf.knownGapFailures.length} known gaps, ${oktaConf.unexpectedFailures.length} unexpected; Entra ${entraConf.passedChecks.length}/${entraConf.totalChecks} pass, ${entraConf.knownGapFailures.length} known gaps, ${entraConf.unexpectedFailures.length} unexpected)`
    );
    console.log(`Total elapsed: ${report.elapsedMs} ms`);
  } catch (err) {
    primaryError = err;
    throw err;
  } finally {
    report.elapsedMs = report.elapsedMs ?? Math.round(performance.now() - startedAt);
    await closeNodeServer(apiServer).catch(() => {});
    if (dbHandle) {
      await dbHandle.db.destroy().catch(() => {});
    }
    if (adminPool) {
      await adminPool.end().catch(() => {});
    }
    if (!keepContainers) {
      if (mockIdpContainerName) runDocker(['rm', '-f', mockIdpContainerName]);
      if (pgContainerName) runDocker(['rm', '-f', pgContainerName]);
    }
    if (jsonOutPath) {
      try {
        fs.mkdirSync(path.dirname(path.resolve(jsonOutPath)), { recursive: true });
        fs.writeFileSync(jsonOutPath, JSON.stringify(report, null, 2), 'utf8');
        console.log(`[verify-mock-idp] Report written to ${jsonOutPath}`);
      } catch (writeErr) {
        console.error(`[verify-mock-idp] Failed to write report to ${jsonOutPath}:`, writeErr);
        if (!primaryError) {
          throw writeErr;
        }
      }
    }
  }
}

main().catch((err) => {
  console.error('[verify-mock-idp] FAILED:', err);
  process.exit(1);
});
