import crypto, { type webcrypto } from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import {
  clearOidcCachesForTests,
  type OidcConfig,
} from '../../src/domain/oidc.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { authenticateSessionToken } from '../../src/repositories/auth-session-repository.js';
import { createScimToken } from '../../src/repositories/scim-repository.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_oidc_scim';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'https://files.example.test';
const IDP_ISSUER = 'https://idp.example.test';
const IDP_CLIENT_ID = 'files-oltp-web';

function buildRoleUrl(baseUrl: string, user: string, password: string): string {
  const parsed = new URL(baseUrl);
  parsed.username = user;
  parsed.password = password;
  return parsed.toString();
}

function base64UrlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function extractCookie(res: Response, name: string): string | undefined {
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')?.split(',') ?? [];
  for (const header of setCookies) {
    const first = header.split(';')[0]?.trim() ?? '';
    if (first.startsWith(`${name}=`)) {
      return decodeURIComponent(first.slice(name.length + 1));
    }
  }
  return undefined;
}

const describePg = ADMIN_URL ? describe : describe.skip;

describePg('Phase 5 Item 1a: OIDC Authorization Code + PKCE, Sessions, & SCIM 2.0 (PG + FORCE RLS)', () => {
  let adminPool: Pool;
  let dbHandle: OltpDbHandle;
  let rsaPair: webcrypto.CryptoKeyPair;
  let rsaJwk: webcrypto.JsonWebKey & { kid: string; use: string; alg: string };

  const tenantA = `t-oidc-a-${crypto.randomUUID().slice(0, 8)}`;
  const tenantB = `t-oidc-b-${crypto.randomUUID().slice(0, 8)}`;
  const adminA = `u-admin-a-${crypto.randomUUID().slice(0, 8)}`;
  const memberA = `u-mem-a-${crypto.randomUUID().slice(0, 8)}`;
  const guestA = `u-guest-a-${crypto.randomUUID().slice(0, 8)}`;
  const adminB = `u-admin-b-${crypto.randomUUID().slice(0, 8)}`;

  let nextIdTokenClaims: Record<string, unknown> = {};
  let capturedNonce = '';
  let capturedCodeChallenge = '';
  let capturedCodeVerifier = '';

  const makeIdToken = async (claims: Record<string, unknown>): Promise<string> => {
    const input = `${base64UrlJson({ alg: 'RS256', kid: 'idp-key-1' })}.${base64UrlJson(claims)}`;
    const sig = await crypto.webcrypto.subtle.sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      rsaPair.privateKey,
      new TextEncoder().encode(input)
    );
    return `${input}.${Buffer.from(sig).toString('base64url')}`;
  };

  const makeMockIdpFetch = (): typeof fetch =>
    (async (url: string | URL, init?: RequestInit) => {
      const target = String(url);
      if (target === `${IDP_ISSUER}/.well-known/openid-configuration`) {
        return new Response(
          JSON.stringify({
            issuer: IDP_ISSUER,
            authorization_endpoint: `${IDP_ISSUER}/authorize`,
            token_endpoint: `${IDP_ISSUER}/token`,
            jwks_uri: `${IDP_ISSUER}/jwks`,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (target === `${IDP_ISSUER}/jwks`) {
        return new Response(JSON.stringify({ keys: [rsaJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (target === `${IDP_ISSUER}/token`) {
        const body = new URLSearchParams(String(init?.body ?? ''));
        capturedCodeVerifier = body.get('code_verifier') ?? '';
        const computedChallenge = crypto
          .createHash('sha256')
          .update(capturedCodeVerifier)
          .digest('base64url');
        expect(computedChallenge).toBe(capturedCodeChallenge);
        const nowSec = Math.floor(Date.now() / 1000);
        const idToken = await makeIdToken({
          iss: IDP_ISSUER,
          aud: IDP_CLIENT_ID,
          nonce: capturedNonce,
          exp: nowSec + 300,
          email_verified: true,
          ...nextIdTokenClaims,
        });
        return new Response(JSON.stringify({ id_token: idToken }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

  const makeOidcConfig = (): OidcConfig => ({
    stateCookieKey: 'oidc-test-secret-key-at-least-32-chars!!',
    appOrigin: APP_ORIGIN,
    defaultTenantId: tenantA,
    sessionTtlSeconds: 3600,
    providers: [
      {
        id: 'okta',
        provider: 'okta',
        issuer: IDP_ISSUER,
        audience: IDP_CLIENT_ID,
        clientSecret: 'test-client-secret',
        sysAdminGroups: ['files-sys-admins'],
        secAdminGroups: ['files-sec-admins'],
      },
    ],
    fetch: makeMockIdpFetch(),
  });

  const performOidcLogin = async (
    app: ReturnType<typeof createOltpApp>,
    tenantId: string,
    claims: Record<string, unknown>,
    returnTo = '/workspace'
  ): Promise<Response> => {
    nextIdTokenClaims = claims;
    const loginRes = await app.request(
      `${APP_ORIGIN}/auth/login?tenant=${encodeURIComponent(tenantId)}&returnTo=${encodeURIComponent(returnTo)}`
    );
    expect(loginRes.status).toBe(302);
    const location = loginRes.headers.get('location')!;
    const authUrl = new URL(location);
    const state = authUrl.searchParams.get('state')!;
    capturedNonce = authUrl.searchParams.get('nonce')!;
    capturedCodeChallenge = authUrl.searchParams.get('code_challenge')!;
    const stateCookie = extractCookie(loginRes, '__Host-files_oidc')!;
    expect(stateCookie).toBeTruthy();

    return app.request(
      `${APP_ORIGIN}/auth/callback?code=auth-code-123&state=${encodeURIComponent(state)}`,
      {
        headers: {
          Cookie: `__Host-files_oidc=${encodeURIComponent(stateCookie)}`,
        },
      }
    );
  };

  beforeAll(async () => {
    clearOidcCachesForTests();
    rsaPair = await crypto.webcrypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    rsaJwk = {
      ...(await crypto.webcrypto.subtle.exportKey('jwk', rsaPair.publicKey)),
      kid: 'idp-key-1',
      use: 'sig',
      alg: 'RS256',
    };

    adminPool = new Pool({ connectionString: ADMIN_URL! });
    await runOltpMigrations(adminPool, { installPgBoss: true });
    await provisionAppRuntimeRole(adminPool, {
      roleName: APP_ROLE,
      password: APP_PASSWORD,
    });
    dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 8 });

    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx.insertInto('tenants').values({ id: tenantA, name: 'OIDC Tenant A', slug: tenantA }).execute();
      await tx
        .insertInto('tenant_policies')
        .values({
          tenant_id: tenantA,
          sso_allowed_domains: ['example.test'],
        })
        .execute();
      await tx
        .insertInto('users')
        .values([
          {
            id: adminA,
            tenant_id: tenantA,
            email: 'admin@example.test',
            display_name: 'Admin A',
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          },
          {
            id: memberA,
            tenant_id: tenantA,
            email: 'member@example.test',
            display_name: 'Member A',
            role: 'member',
            user_type: 'member',
            status: 'active',
          },
          {
            id: guestA,
            tenant_id: tenantA,
            email: 'guest@example.test',
            display_name: 'Guest A',
            role: 'sys_admin',
            user_type: 'guest',
            status: 'active',
          },
        ])
        .execute();
    });

    await withTenantTransaction(dbHandle.db, tenantB, async (tx) => {
      await tx.insertInto('tenants').values({ id: tenantB, name: 'OIDC Tenant B', slug: tenantB }).execute();
      await tx.insertInto('tenant_policies').values({ tenant_id: tenantB }).execute();
      await tx
        .insertInto('users')
        .values({
          id: adminB,
          tenant_id: tenantB,
          email: 'adminb@other.test',
          display_name: 'Admin B',
          role: 'sys_admin',
          user_type: 'member',
          status: 'active',
        })
        .execute();
    });
  });

  afterAll(async () => {
    await dbHandle?.close();
    await adminPool?.end();
  });

  it('executes full OIDC PKCE flow, enforces SSO domain & guest isolation, CSRF Origin, role sync, and logout', async () => {
    const app = createOltpApp({
      db: dbHandle.db,
      oidc: makeOidcConfig(),
    });

    // 1. Blocked SSO email domain -> 403 + committed audit log
    const blockedDomainRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-evil',
      email: 'mallory@blocked.test',
      name: 'Mallory',
    });
    expect(blockedDomainRes.status).toBe(403);
    expect((await blockedDomainRes.json()) as { code: string }).toMatchObject({
      code: 'SSO_DOMAIN_NOT_ALLOWED',
    });
    const blockedDomainAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.sso_domain_blocked')
        .where('target_id', '=', tenantA)
        .execute()
    );
    expect(blockedDomainAudit).toHaveLength(1);
    expect(blockedDomainAudit[0]?.status).toBe('blocked');

    // 2. Guest email collision -> 409 ACCOUNT_LINK_CONFLICT (never promote guest!)
    const guestConflictRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-guest-attempt',
      email: 'guest@example.test',
      name: 'Guest Attempt',
    });
    expect(guestConflictRes.status).toBe(409);
    expect((await guestConflictRes.json()) as { code: string }).toMatchObject({
      code: 'ACCOUNT_LINK_CONFLICT',
    });
    const linkConflictAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.account_link_conflict')
        .execute()
    );
    expect(linkConflictAudit).toHaveLength(1);
    expect(linkConflictAudit[0]?.status).toBe('blocked');

    // 2b. Unverified email JIT -> 403 EMAIL_NOT_VERIFIED + audit_logs
    const unverifiedRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-unverified-1',
      email: 'unverified@example.test',
      email_verified: false,
      name: 'Unverified User',
    });
    expect(unverifiedRes.status).toBe(403);
    const unverifiedAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.email_unverified_blocked')
        .execute()
    );
    expect(unverifiedAudit).toHaveLength(1);
    expect(unverifiedAudit[0]?.status).toBe('blocked');

    // 2c. Suspended existing OIDC user -> 403 USER_SUSPENDED + audit_logs
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .insertInto('users')
        .values({
          id: `u-susp-oidc-${crypto.randomUUID().slice(0, 8)}`,
          tenant_id: tenantA,
          email: 'susp-oidc@example.test',
          display_name: 'Suspended OIDC',
          role: 'member',
          user_type: 'member',
          status: 'suspended',
          idp_issuer: IDP_ISSUER,
          external_idp_id: 'sub-susp-oidc-1',
        })
        .execute()
    );
    const suspLoginRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-susp-oidc-1',
      email: 'susp-oidc@example.test',
      name: 'Suspended OIDC',
    });
    expect(suspLoginRes.status).toBe(403);
    const suspLoginAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.login_suspended_blocked')
        .execute()
    );
    expect(suspLoginAudit).toHaveLength(1);
    expect(suspLoginAudit[0]?.status).toBe('blocked');

    // 2d. Invalid OIDC callback token verification -> audit_logs auth.oidc_verification_failed
    const badCallbackRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-bad-nonce',
      email: 'badnonce@example.test',
      nonce: 'wrong-nonce-value',
    });
    expect(badCallbackRes.status).toBe(401);
    const oidcFailAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.oidc_verification_failed')
        .where('target_id', '=', 'INVALID_NONCE')
        .execute()
    );
    expect(oidcFailAudit).toHaveLength(1);
    expect(oidcFailAudit[0]?.status).toBe('blocked');
    expect((oidcFailAudit[0]?.metadata_json as { code?: string } | null)?.code).toBe(
      'INVALID_NONCE'
    );

    // 3. First-time verified-email link for pre-registered member + role sync (member -> sys_admin)
    const linkRes = await performOidcLogin(
      app,
      tenantA,
      {
        sub: 'sub-admin-a',
        email: 'admin@example.test',
        name: 'Admin A Linked',
        groups: ['files-sys-admins'],
      },
      'https://evil.example/redirect'
    );
    expect(linkRes.status).toBe(302);
    expect(linkRes.headers.get('location')).toBe(`${APP_ORIGIN}/workspace`);
    const adminSession = extractCookie(linkRes, '__Host-files_session')!;
    expect(adminSession).toBeTruthy();

    // Cross-tenant OIDC login using provider bound to tenantA MUST be rejected (`C-1`)
    const crossTenantLoginRes = await app.request(
      `${APP_ORIGIN}/auth/login?idp=okta&tenant=${encodeURIComponent(tenantB)}`
    );
    expect(crossTenantLoginRes.status).toBe(403);
    expect(((await crossTenantLoginRes.json()) as { code?: string }).code).toBe(
      'OIDC_TENANT_NOT_ALLOWED'
    );

    // Verify session authenticates /api/auth/me and /v1/oltp/auth/me
    const meRes = await app.request(`${APP_ORIGIN}/api/auth/me`, {
      headers: { Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}` },
    });
    expect(meRes.status).toBe(200);
    expect(((await meRes.json()) as { user: { id: string } }).user.id).toBe(adminA);

    // 4. CSRF Origin check enforced on unsafe cookie-authenticated requests
    const noOriginPost = await app.request(`${APP_ORIGIN}/v1/oltp/folders`, {
      method: 'POST',
      headers: {
        Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'ShouldFail' }),
    });
    expect(noOriginPost.status).toBe(403);

    const validOriginPost = await app.request(`${APP_ORIGIN}/v1/oltp/folders`, {
      method: 'POST',
      headers: {
        Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name: 'OidcFolder' }),
    });
    expect(validOriginPost.status).toBe(201);

    // 5. JIT provision new member with role sync bump test
    const jitRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-jit-1',
      email: 'jit@example.test',
      name: 'JIT User',
      groups: ['employees'],
    });
    expect(jitRes.status).toBe(302);
    const jitSession = extractCookie(jitRes, '__Host-files_session')!;

    const epochBefore = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantA).executeTakeFirstOrThrow()
    );
    const promoteRes = await performOidcLogin(app, tenantA, {
      sub: 'sub-jit-1',
      email: 'jit@example.test',
      name: 'JIT User',
      groups: ['files-sec-admins'],
    });
    expect(promoteRes.status).toBe(302);
    const epochAfter = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantA).executeTakeFirstOrThrow()
    );
    expect(BigInt(epochAfter.authz_epoch)).toBeGreaterThan(BigInt(epochBefore.authz_epoch));

    const jitUser = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('users')
        .select('id')
        .where('tenant_id', '=', tenantA)
        .where('email', '=', 'jit@example.test')
        .executeTakeFirstOrThrow()
    );
    const oidcLifecycleAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'actor_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', 'in', ['user.jit_provision', 'user.role_sync', 'auth.oidc_login'])
        .execute()
    );
    const jitProvisionAudits = oidcLifecycleAudits.filter(
      (r) => r.action === 'user.jit_provision' && r.target_id === jitUser.id
    );
    expect(jitProvisionAudits).toHaveLength(1);
    expect(jitProvisionAudits[0]?.status).toBe('allowed');
    const jitRoleSyncAudits = oidcLifecycleAudits.filter(
      (r) => r.action === 'user.role_sync' && r.target_id === jitUser.id
    );
    expect(jitRoleSyncAudits).toHaveLength(1);
    expect(jitRoleSyncAudits[0]?.status).toBe('allowed');
    const jitLoginAudits = oidcLifecycleAudits.filter(
      (r) => r.action === 'auth.oidc_login' && r.actor_id === jitUser.id
    );
    expect(jitLoginAudits.length).toBeGreaterThanOrEqual(1);
    expect(jitLoginAudits.every((r) => r.status === 'allowed')).toBe(true);

    // 6. Logout revokes session immediately
    const logoutRes = await app.request(`${APP_ORIGIN}/auth/logout`, {
      method: 'POST',
      headers: {
        Cookie: `__Host-files_session=${encodeURIComponent(jitSession)}`,
        Origin: APP_ORIGIN,
      },
    });
    expect(logoutRes.status).toBe(200);
    const afterLogout = await app.request(`${APP_ORIGIN}/api/auth/me`, {
      headers: { Cookie: `__Host-files_session=${encodeURIComponent(jitSession)}` },
    });
    expect(afterLogout.status).toBe(401);

    const logoutAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'actor_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'auth.logout')
        .where('actor_id', '=', jitUser.id)
        .execute()
    );
    expect(logoutAudit).toHaveLength(1);
    expect(logoutAudit[0]?.status).toBe('allowed');
  });

  it('enforces SCIM token RBAC, Users/Groups provisioning, instant session revocation, FORCE RLS, and Retraced CRUD validity', async () => {
    const app = createOltpApp({
      db: dbHandle.db,
      oidc: makeOidcConfig(),
    });

    // Get session cookies for adminA, memberA, guestA via direct OIDC login for adminA
    const adminLogin = await performOidcLogin(app, tenantA, {
      sub: 'sub-admin-a',
      email: 'admin@example.test',
      name: 'Admin A',
      groups: ['files-sys-admins'],
    });
    const adminSession = extractCookie(adminLogin, '__Host-files_session')!;

    // Test header-auth guest/member cannot manage SCIM tokens
    const headerApp = createOltpApp({
      db: dbHandle.db,
      allowTestHeaderAuth: true,
      oidc: makeOidcConfig(),
    });
    expect(
      (
        await headerApp.request(`${APP_ORIGIN}/v1/oltp/admin/scim-tokens`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': memberA,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ name: 'nope', idpIssuer: IDP_ISSUER }),
        })
      ).status
    ).toBe(403);
    expect(
      (
        await headerApp.request(`${APP_ORIGIN}/v1/oltp/admin/scim-tokens`, {
          method: 'POST',
          headers: {
            'X-Oltp-Tenant-Id': tenantA,
            'X-Oltp-User-Id': guestA,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ name: 'guest-nope', idpIssuer: IDP_ISSUER }),
        })
      ).status
    ).toBe(403);

    // 1. Admin creates SCIM token (plaintext returned once) & rotates it
    const createTokRes = await app.request(`${APP_ORIGIN}/v1/oltp/admin/scim-tokens`, {
      method: 'POST',
      headers: {
        Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': `scim-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({ name: 'Okta SCIM', idpIssuer: IDP_ISSUER }),
    });
    expect(createTokRes.status).toBe(201);
    const createdTok = (await createTokRes.json()) as {
      token: string;
      scimToken: { id: string };
    };
    expect(createdTok.token.startsWith('scim_')).toBe(true);

    // Audit metadata must NOT contain plaintext token
    const tokAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'metadata_json'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'scim.token_created')
        .execute()
    );
    expect(JSON.stringify(tokAudits)).not.toContain(createdTok.token);

    const rotateRes = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${createdTok.scimToken.id}/rotate`,
      {
        method: 'POST',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(rotateRes.status).toBe(200);
    const rotated = (await rotateRes.json()) as { token: string; scimToken: { id: string } };
    const oldToken = createdTok.token;
    const scimToken = rotated.token;

    // Old token immediately invalid
    expect(
      (
        await app.request(`${APP_ORIGIN}/scim/v2/ServiceProviderConfig`, {
          headers: { Authorization: `Bearer ${oldToken}` },
        })
      ).status
    ).toBe(401);

    // Spoofed X-Tenant-Id is strictly ignored (always resolves tenantA from token hash)
    const listUsersRes = await app.request(`${APP_ORIGIN}/scim/v2/Users`, {
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'X-Tenant-Id': tenantB,
      },
    });
    expect(listUsersRes.status).toBe(200);
    expect(listUsersRes.headers.get('content-type')).toContain('application/scim+json');
    const listUsersBody = (await listUsersRes.json()) as {
      Resources: Array<{ id: string; userName: string }>;
    };
    // Guest row must NOT appear in SCIM Users listing
    expect(listUsersBody.Resources.some((u) => u.id === guestA)).toBe(false);
    expect(listUsersBody.Resources.some((u) => u.id === adminB)).toBe(false);

    // Unsupported/malformed SCIM filters MUST fail closed with 400 invalidFilter (never return unfiltered listing)
    const badUserFilter = await app.request(
      `${APP_ORIGIN}/scim/v2/Users?filter=${encodeURIComponent('active eq false')}`,
      { headers: { Authorization: `Bearer ${scimToken}` } }
    );
    expect(badUserFilter.status).toBe(400);
    expect(((await badUserFilter.json()) as { scimType?: string }).scimType).toBe('invalidFilter');

    const badGroupFilter = await app.request(
      `${APP_ORIGIN}/scim/v2/Groups?filter=${encodeURIComponent('displayName eq "Eng" and externalId eq "x"')}`,
      { headers: { Authorization: `Bearer ${scimToken}` } }
    );
    expect(badGroupFilter.status).toBe(400);
    expect(((await badGroupFilter.json()) as { scimType?: string }).scimType).toBe('invalidFilter');

    // 2. Create SCIM user, sign in via OIDC, then PATCH active="False" -> instant session revocation + sync_changes
    const scimCreateRes = await app.request(`${APP_ORIGIN}/scim/v2/Users`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        externalId: 'scim-ext-carol',
        userName: 'carol@example.test',
        displayName: 'Carol SCIM',
        active: true,
      }),
    });
    expect(scimCreateRes.status).toBe(201);
    const carol = (await scimCreateRes.json()) as { id: string };

    // Creating a SCIM user with guest email conflicts 409
    expect(
      (
        await app.request(`${APP_ORIGIN}/scim/v2/Users`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({ userName: 'guest@example.test', displayName: 'Dup Guest' }),
        })
      ).status
    ).toBe(409);

    const carolLogin = await performOidcLogin(app, tenantA, {
      sub: 'scim-ext-carol',
      email: 'carol@example.test',
      name: 'Carol SCIM',
    });
    expect(carolLogin.status).toBe(302);
    const carolSession = extractCookie(carolLogin, '__Host-files_session')!;
    expect(
      (
        await app.request(`${APP_ORIGIN}/api/auth/me`, {
          headers: { Cookie: `__Host-files_session=${encodeURIComponent(carolSession)}` },
        })
      ).status
    ).toBe(200);

    const suspendRes = await app.request(`${APP_ORIGIN}/scim/v2/Users/${carol.id}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        Operations: [{ op: 'Replace', path: 'active', value: 'False' }],
      }),
    });
    expect(suspendRes.status).toBe(200);

    // Carol's session is revoked IMMEDIATELY!
    expect(
      (
        await app.request(`${APP_ORIGIN}/api/auth/me`, {
          headers: { Cookie: `__Host-files_session=${encodeURIComponent(carolSession)}` },
        })
      ).status
    ).toBe(401);

    const suspendSync = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('sync_changes')
        .select(['entity_type', 'entity_id', 'action'])
        .where('tenant_id', '=', tenantA)
        .where('entity_id', '=', carol.id)
        .where('action', '=', 'user.suspended')
        .executeTakeFirst()
    );
    expect(suspendSync).toEqual({
      entity_type: 'user',
      entity_id: carol.id,
      action: 'user.suspended',
    });

    // 3. SCIM Groups: reject guest/cross-tenant members, bump authz_epoch + permission_epoch on change
    expect(
      (
        await app.request(`${APP_ORIGIN}/scim/v2/Groups`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({ displayName: 'BadGuest', members: [{ value: guestA }] }),
        })
      ).status
    ).toBe(400);
    expect(
      (
        await app.request(`${APP_ORIGIN}/scim/v2/Groups`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({ displayName: 'BadCross', members: [{ value: adminB }] }),
        })
      ).status
    ).toBe(400);

    const grpCreate = await app.request(`${APP_ORIGIN}/scim/v2/Groups`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        externalId: 'grp-eng',
        displayName: 'Engineering',
        members: [{ value: memberA }],
      }),
    });
    expect(grpCreate.status).toBe(201);
    const grp = (await grpCreate.json()) as { id: string; members: Array<{ value: string }> };
    expect(grp.members.map((m) => m.value)).toEqual([memberA]);

    const epochBeforeGrpPatch = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantA).executeTakeFirstOrThrow()
    );
    const grpPatch = await app.request(`${APP_ORIGIN}/scim/v2/Groups/${grp.id}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        Operations: [{ op: 'Remove', path: `members[value eq "${memberA}"]` }],
      }),
    });
    expect(grpPatch.status).toBe(200);
    const epochAfterGrpPatch = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('tenants').select('authz_epoch').where('id', '=', tenantA).executeTakeFirstOrThrow()
    );
    expect(BigInt(epochAfterGrpPatch.authz_epoch)).toBeGreaterThan(
      BigInt(epochBeforeGrpPatch.authz_epoch)
    );

    const grpDel = await app.request(`${APP_ORIGIN}/scim/v2/Groups/${grp.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${scimToken}` },
    });
    expect(grpDel.status).toBe(204);

    // 3b. Concurrent SCIM membership edits on the same user across different groups must not deadlock
    const [concCreateA, concCreateB] = await Promise.all([
      app.request(`${APP_ORIGIN}/scim/v2/Groups`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${scimToken}`,
          'Content-Type': 'application/scim+json',
        },
        body: JSON.stringify({
          externalId: 'grp-conc-a',
          displayName: 'Concurrent Alpha',
          members: [{ value: memberA }],
        }),
      }),
      app.request(`${APP_ORIGIN}/scim/v2/Groups`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${scimToken}`,
          'Content-Type': 'application/scim+json',
        },
        body: JSON.stringify({
          externalId: 'grp-conc-b',
          displayName: 'Concurrent Beta',
          members: [{ value: memberA }],
        }),
      }),
    ]);
    expect(concCreateA.status).toBe(201);
    expect(concCreateB.status).toBe(201);
    const grpA = (await concCreateA.json()) as { id: string };
    const grpB = (await concCreateB.json()) as { id: string };

    // Repeated concurrent remove/add cycles across both groups + concurrent user patch
    for (let i = 0; i < 5; i += 1) {
      const [rmA, rmB] = await Promise.all([
        app.request(`${APP_ORIGIN}/scim/v2/Groups/${grpA.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [{ op: 'Remove', path: `members[value eq "${memberA}"]` }],
          }),
        }),
        app.request(`${APP_ORIGIN}/scim/v2/Groups/${grpB.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [{ op: 'Remove', path: `members[value eq "${memberA}"]` }],
          }),
        }),
      ]);
      expect(rmA.status).toBe(200);
      expect(rmB.status).toBe(200);

      const [addA, addB, userPatch] = await Promise.all([
        app.request(`${APP_ORIGIN}/scim/v2/Groups/${grpA.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [{ op: 'Add', path: 'members', value: [{ value: memberA }] }],
          }),
        }),
        app.request(`${APP_ORIGIN}/scim/v2/Groups/${grpB.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [{ op: 'Add', path: 'members', value: [{ value: memberA }] }],
          }),
        }),
        app.request(`${APP_ORIGIN}/scim/v2/Users/${memberA}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [{ op: 'Replace', path: 'displayName', value: `Member A ${i}` }],
          }),
        }),
      ]);
      expect(addA.status).toBe(200);
      expect(addB.status).toBe(200);
      expect(userPatch.status).toBe(200);
    }

    // 3c. Concurrent SCIM membership edits on adminA + governance tenant-policy updates must not deadlock
    for (let i = 0; i < 5; i += 1) {
      const op = i % 2 === 0 ? 'Add' : 'Remove';
      const [scimRes, govRes] = await Promise.all([
        app.request(`${APP_ORIGIN}/scim/v2/Groups/${grpA.id}`, {
          method: 'PATCH',
          headers: {
            Authorization: `Bearer ${scimToken}`,
            'Content-Type': 'application/scim+json',
          },
          body: JSON.stringify({
            Operations: [
              op === 'Add'
                ? { op: 'Add', path: 'members', value: [{ value: adminA }] }
                : { op: 'Remove', path: `members[value eq "${adminA}"]` },
            ],
          }),
        }),
        app.request(`${APP_ORIGIN}/v1/oltp/governance/tenant-policy`, {
          method: 'PATCH',
          headers: {
            Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
            Origin: APP_ORIGIN,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ expectedVersion: 1 + i, maxLinkExpirationDays: 10 + i }),
        }),
      ]);
      expect(scimRes.status).toBe(200);
      expect([200, 409]).toContain(govRes.status);
    }

    // 4. FORCE RLS isolates tenantB from tenantA sessions and scim_tokens
    const crossSessions = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('sessions').select('id').execute()
    );
    const crossTokens = await withTenantTransaction(dbHandle.db, tenantB, (tx) =>
      tx.selectFrom('scim_tokens').select('id').execute()
    );
    expect(crossSessions).toEqual([]);
    expect(crossTokens).toEqual([]);

    // 5. All emitted Retraced outbox rows map cleanly through buildRetracedEventPayload
    const retracedRows = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('outbox_events')
        .selectAll()
        .where('tenant_id', '=', tenantA)
        .where('sink', '=', 'retraced')
        .execute()
    );
    expect(retracedRows.length).toBeGreaterThanOrEqual(8);
    for (const row of retracedRows) {
      const built = buildRetracedEventPayload(row);
      expect(built.ok, `failed Retraced payload mapping for ${row.event_type}`).toBe(true);
    }

    // Assert SCIM audit_logs rows persisted for operations created in this test
    const scimAudits = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', 'in', [
          'scim.token_created',
          'scim.token_rotated',
          'scim.user_created',
          'scim.user_updated',
          'scim.user_suspended',
          'scim.group_created',
          'scim.group_updated',
          'scim.group_deleted',
        ])
        .execute()
    );
    const expectedScimExact: Array<[string, string]> = [
      ['scim.token_created', createdTok.scimToken.id],
      ['scim.token_rotated', rotated.scimToken.id],
      ['scim.user_created', carol.id],
      ['scim.user_suspended', carol.id],
      ['scim.group_created', grp.id],
      ['scim.group_updated', grp.id],
      ['scim.group_deleted', grp.id],
    ];
    for (const [expectedAction, expectedTargetId] of expectedScimExact) {
      const matched = scimAudits.filter(
        (r) => r.action === expectedAction && r.target_id === expectedTargetId
      );
      expect(matched, `expected 1 ${expectedAction} for ${expectedTargetId}`).toHaveLength(1);
      expect(matched[0]?.status).toBe('allowed');
    }
    const memberUpdatedAudits = scimAudits.filter(
      (r) => r.action === 'scim.user_updated' && r.target_id === memberA
    );
    expect(memberUpdatedAudits.length).toBeGreaterThanOrEqual(1);
    expect(memberUpdatedAudits.every((r) => r.status === 'allowed')).toBe(true);

    // 6. Phase 5 M-3 regressions: PUT omitting `active` preserves suspended status,
    //    and rotating a revoked SCIM token returns 409 SCIM_TOKEN_ALREADY_REVOKED.
    const carolPutRes = await app.request(`${APP_ORIGIN}/scim/v2/Users/${carol.id}`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${scimToken}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        externalId: 'scim-ext-carol',
        userName: 'carol@example.test',
        displayName: 'Carol Still Suspended',
      }),
    });
    expect(carolPutRes.status).toBe(200);
    const carolPutBody = (await carolPutRes.json()) as { active: boolean; displayName: string };
    expect(carolPutBody.active).toBe(false);
    expect(carolPutBody.displayName).toBe('Carol Still Suspended');

    const revokeTokRes = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${createdTok.scimToken.id}`,
      {
        method: 'DELETE',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(revokeTokRes.status).toBe(200);

    // Revoke a fresh active SCIM token so scim.token_revoked audit_logs row is emitted
    const activeTokRes = await app.request(`${APP_ORIGIN}/v1/oltp/admin/scim-tokens`, {
      method: 'POST',
      headers: {
        Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        'Idempotency-Key': `scim-${crypto.randomUUID()}`,
      },
      body: JSON.stringify({ name: 'Revoke Audit Check', idpIssuer: IDP_ISSUER }),
    });
    expect(activeTokRes.status).toBe(201);
    const activeTokJson = (await activeTokRes.json()) as { scimToken: { id: string } };
    const activeRevokeRes = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${activeTokJson.scimToken.id}`,
      {
        method: 'DELETE',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(activeRevokeRes.status).toBe(200);

    const revokeTokAudit = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .selectFrom('audit_logs')
        .select(['action', 'target_id', 'status'])
        .where('tenant_id', '=', tenantA)
        .where('action', '=', 'scim.token_revoked')
        .where('target_id', '=', activeTokJson.scimToken.id)
        .execute()
    );
    expect(revokeTokAudit).toHaveLength(1);
    expect(revokeTokAudit[0]?.status).toBe('allowed');

    const rotateRevokedRes = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${createdTok.scimToken.id}/rotate`,
      {
        method: 'POST',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(rotateRevokedRes.status).toBe(409);
    expect(((await rotateRevokedRes.json()) as { code?: string }).code).toBe(
      'SCIM_TOKEN_ALREADY_REVOKED'
    );

    // 7. Delta 2 (0013_scim_user_name_fields): persist & return SCIM name.givenName / familyName
    const nameTok = await createScimToken(
      dbHandle.db,
      {
        id: adminA,
        tenantId: tenantA,
        email: 'admin@example.test',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      },
      { name: 'scim-name-test', idpIssuer: IDP_ISSUER }
    );
    const createNamedRes = await app.request(`${APP_ORIGIN}/scim/v2/Users`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${nameTok.token}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        userName: 'diana@example.test',
        displayName: 'Diana Prince',
        name: { givenName: 'Diana', familyName: 'Prince' },
        active: true,
      }),
    });
    expect(createNamedRes.status).toBe(201);
    const diana = (await createNamedRes.json()) as {
      id: string;
      displayName: string;
      name?: { formatted?: string; givenName?: string; familyName?: string };
    };
    expect(diana.name).toEqual({
      formatted: 'Diana Prince',
      givenName: 'Diana',
      familyName: 'Prince',
    });

    // Entra-style partial PATCH on name.givenName keeps familyName & displayName
    const patchGivenRes = await app.request(`${APP_ORIGIN}/scim/v2/Users/${diana.id}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${nameTok.token}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        Operations: [{ op: 'Replace', path: 'name.givenName', value: 'Updated' }],
      }),
    });
    expect(patchGivenRes.status).toBe(200);
    const dianaPatched = (await patchGivenRes.json()) as {
      displayName: string;
      name?: { formatted?: string; givenName?: string; familyName?: string };
    };
    expect(dianaPatched.displayName).toBe('Diana Prince');
    expect(dianaPatched.name).toEqual({
      formatted: 'Diana Prince',
      givenName: 'Updated',
      familyName: 'Prince',
    });

    // Remove name.familyName clears only familyName
    const removeFamilyRes = await app.request(`${APP_ORIGIN}/scim/v2/Users/${diana.id}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${nameTok.token}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        Operations: [{ op: 'Remove', path: 'name.familyName' }],
      }),
    });
    expect(removeFamilyRes.status).toBe(200);
    const dianaRemoved = (await removeFamilyRes.json()) as {
      name?: { formatted?: string; givenName?: string; familyName?: string };
    };
    expect(dianaRemoved.name).toEqual({
      formatted: 'Diana Prince',
      givenName: 'Updated',
    });

    // Okta-style PUT full replacement persists updated givenName & familyName
    const putNamedRes = await app.request(`${APP_ORIGIN}/scim/v2/Users/${diana.id}`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${nameTok.token}`,
        'Content-Type': 'application/scim+json',
      },
      body: JSON.stringify({
        userName: 'diana@example.test',
        displayName: 'Diana Wayne',
        name: { givenName: 'Diana', familyName: 'Wayne' },
        active: true,
      }),
    });
    expect(putNamedRes.status).toBe(200);
    const dianaPut = (await putNamedRes.json()) as {
      displayName: string;
      name?: { formatted?: string; givenName?: string; familyName?: string };
    };
    expect(dianaPut.name).toEqual({
      formatted: 'Diana Wayne',
      givenName: 'Diana',
      familyName: 'Wayne',
    });
  });

  it('Issue #51 Batch A: returns 404 for unknown SCIM token rotate/revoke and 403 for suspended live session', async () => {
    const app = createOltpApp({
      db: dbHandle.db,
      oidc: makeOidcConfig(),
    });
    const adminLogin = await performOidcLogin(app, tenantA, {
      sub: 'sub-admin-a',
      email: 'admin@example.test',
      name: 'Admin A',
      groups: ['files-sys-admins'],
    });
    const adminSession = extractCookie(adminLogin, '__Host-files_session')!;
    const missingTokenId = crypto.randomUUID();

    // scim-repository.ts:234 — rotate missing token -> 404
    const rotateMissing = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${missingTokenId}/rotate`,
      {
        method: 'POST',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(rotateMissing.status).toBe(404);
    expect(((await rotateMissing.json()) as { code?: string }).code).toBe('SCIM_TOKEN_NOT_FOUND');

    // scim-repository.ts:309 — revoke missing token -> 404
    const revokeMissing = await app.request(
      `${APP_ORIGIN}/v1/oltp/admin/scim-tokens/${missingTokenId}`,
      {
        method: 'DELETE',
        headers: {
          Cookie: `__Host-files_session=${encodeURIComponent(adminSession)}`,
          Origin: APP_ORIGIN,
        },
      }
    );
    expect(revokeMissing.status).toBe(404);
    expect(((await revokeMissing.json()) as { code?: string }).code).toBe('SCIM_TOKEN_NOT_FOUND');

    // auth-session-repository.ts:183 — live (unrevoked) session for suspended user -> 403 ACCOUNT_SUSPENDED
    const suspUserId = `u-susp-sess-${crypto.randomUUID().slice(0, 8)}`;
    await withTenantTransaction(dbHandle.db, tenantA, async (tx) => {
      await tx
        .insertInto('users')
        .values({
          id: suspUserId,
          tenant_id: tenantA,
          email: `susp-${crypto.randomUUID().slice(0, 6)}@example.test`,
          display_name: 'Suspended Session User',
          role: 'member',
          user_type: 'member',
          status: 'active',
        })
        .execute();
    });
    const suspUserEmail = await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx.selectFrom('users').select('email').where('id', '=', suspUserId).executeTakeFirstOrThrow()
    );
    const sessLogin = await performOidcLogin(app, tenantA, {
      sub: `sub-${suspUserId}`,
      email: suspUserEmail.email,
      name: 'Suspended Session User',
    });
    const rawSession = extractCookie(sessLogin, '__Host-files_session')!;
    await withTenantTransaction(dbHandle.db, tenantA, (tx) =>
      tx
        .updateTable('users')
        .set({ status: 'suspended' })
        .where('tenant_id', '=', tenantA)
        .where('id', '=', suspUserId)
        .execute()
    );
    const authRes = await authenticateSessionToken(dbHandle.db, rawSession);
    expect(authRes).toMatchObject({ ok: false, status: 403, code: 'ACCOUNT_SUSPENDED' });
  });
});
