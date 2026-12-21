import crypto, { type webcrypto } from 'node:crypto';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  clearOidcCachesForTests,
  decryptCookiePayload,
  encryptCookiePayload,
  isSsoEmailDomainAllowed,
  sanitizeReturnTo,
  validateOidcConfig,
  verifyCsrfOrigin,
  verifyOidcIdToken,
  type OidcProviderConfig,
} from '../../src/domain/oidc.js';
import {
  normalizeScimGroupPayload,
  normalizeScimUserPayload,
  parseScimBoolean,
  parseScimFilterEq,
  parseScimGroupPatch,
  parseScimPagination,
  parseScimUserPatch,
  toScimUserResource,
} from '../../src/domain/scim.js';
import { resolveRetracedCrud } from '../../src/observability/retraced-publisher.js';

function base64UrlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

async function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: webcrypto.CryptoKey,
  alg: 'RS256' | 'ES256'
): Promise<string> {
  const input = `${base64UrlJson(header)}.${base64UrlJson(payload)}`;
  const sig = await crypto.webcrypto.subtle.sign(
    alg === 'RS256'
      ? { name: 'RSASSA-PKCS1-v1_5' }
      : { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(input)
  );
  return `${input}.${Buffer.from(sig).toString('base64url')}`;
}

describe('OIDC / SCIM domain & security guards', () => {
  beforeEach(() => {
    clearOidcCachesForTests();
  });

  it('seals/unseals AES-GCM cookie payloads and rejects tampering or wrong keys', async () => {
    const key = 'test-cookie-key-at-least-32-characters-long!';
    const sealed = await encryptCookiePayload(key, { state: 'abc', nonce: 'xyz', exp: 999 });
    expect(await decryptCookiePayload(key, sealed)).toEqual({
      state: 'abc',
      nonce: 'xyz',
      exp: 999,
    });
    expect(await decryptCookiePayload(`${key}!`, sealed)).toBeNull();
    const tampered = `${sealed.slice(0, -2)}AA`;
    expect(await decryptCookiePayload(key, tampered)).toBeNull();
  });

  it('sanitizes returnTo, checks SSO domains, validates CSRF Origin, and validates config URLs', () => {
    expect(sanitizeReturnTo('/workspace/folder/123?tab=files')).toBe(
      '/workspace/folder/123?tab=files'
    );
    expect(sanitizeReturnTo('https://evil.example/phish')).toBe('/workspace');
    expect(sanitizeReturnTo('//evil.example/phish')).toBe('/workspace');
    expect(sanitizeReturnTo('/\\evil.example')).toBe('/workspace');
    expect(sanitizeReturnTo('/ok\r\nSet-Cookie: evil=1')).toBe('/workspace');

    expect(isSsoEmailDomainAllowed('alice@example.com', [])).toBe(false);
    expect(isSsoEmailDomainAllowed('alice@Example.COM', ['@example.com'])).toBe(true);
    expect(isSsoEmailDomainAllowed('mallory@other.com', ['example.com'])).toBe(false);
    expect(sanitizeReturnTo('/.//evil.example/phish')).toBe('/workspace');
    expect(sanitizeReturnTo('/a/..//evil.example/phish')).toBe('/workspace');

    expect(
      verifyCsrfOrigin({ method: 'GET', origin: undefined, expectedOrigin: 'https://files.test' }).ok
    ).toBe(true);
    expect(
      verifyCsrfOrigin({
        method: 'POST',
        origin: 'https://files.test',
        expectedOrigin: 'https://files.test',
      }).ok
    ).toBe(true);
    expect(
      verifyCsrfOrigin({
        method: 'POST',
        origin: undefined,
        expectedOrigin: 'https://files.test',
      })
    ).toMatchObject({ ok: false, status: 403, code: 'CSRF_ORIGIN_REQUIRED' });
    expect(
      verifyCsrfOrigin({
        method: 'DELETE',
        origin: 'https://evil.test',
        expectedOrigin: 'https://files.test',
      })
    ).toMatchObject({ ok: false, status: 403, code: 'CSRF_ORIGIN_INVALID' });

    expect(() =>
      validateOidcConfig({
        stateCookieKey: 'short',
        appOrigin: 'https://files.test',
        providers: [],
      })
    ).toThrow();
    expect(() =>
      validateOidcConfig({
        stateCookieKey: 'a'.repeat(32),
        appOrigin: 'https://files.test',
        providers: [
          {
            id: 'bad-http',
            provider: 'generic',
            issuer: 'http://idp.example.com',
            audience: 'client-1',
          },
        ],
      })
    ).toThrow();
  });

  it('verifies RS256 and ES256 ID tokens strictly and rejects alg/nonce/aud/iss/tid/exp violations', async () => {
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
    const ecPair = await crypto.webcrypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const rsaJwk = {
      ...(await crypto.webcrypto.subtle.exportKey('jwk', rsaPair.publicKey)),
      kid: 'rsa-1',
      use: 'sig',
      alg: 'RS256',
    };
    const ecJwk = {
      ...(await crypto.webcrypto.subtle.exportKey('jwk', ecPair.publicKey)),
      kid: 'ec-1',
      use: 'sig',
      alg: 'ES256',
    };
    const mockFetch = (async () =>
      new Response(JSON.stringify({ keys: [rsaJwk, ecJwk] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    const entraProvider: OidcProviderConfig = {
      id: 'entra',
      provider: 'entra_id',
      issuer: 'https://login.microsoftonline.com/tenant-uuid/v2.0',
      audience: 'files-client',
      jwksUri: 'https://login.microsoftonline.com/tenant-uuid/discovery/v2.0/keys',
      expectedEntraTenantId: 'tenant-uuid',
      sysAdminGroups: ['grp-sys-admin'],
      secAdminGroups: ['grp-sec-admin'],
    };

    const nowSec = Math.floor(Date.now() / 1000);
    const validRs256 = await signJwt(
      { alg: 'RS256', kid: 'rsa-1' },
      {
        iss: entraProvider.issuer,
        aud: entraProvider.audience,
        tid: 'tenant-uuid',
        oid: 'oid-alice',
        sub: 'sub-alice',
        email: 'Alice@Example.com',
        email_verified: true,
        name: 'Alice Admin',
        nonce: 'nonce-123',
        exp: nowSec + 300,
        groups: ['grp-sys-admin'],
      },
      rsaPair.privateKey,
      'RS256'
    );
    const claims = await verifyOidcIdToken(validRs256, entraProvider, 'nonce-123', mockFetch, nowSec);
    expect(claims).toMatchObject({
      externalIdpId: 'oid-alice',
      email: 'alice@example.com',
      emailVerified: true,
      resolvedRole: 'sys_admin',
    });

    // Entra nOAuth regression: missing email_verified & xms_edov MUST stay unverified (`H-2`)
    const noEmailVerified = await signJwt(
      { alg: 'RS256', kid: 'rsa-1' },
      {
        iss: entraProvider.issuer,
        aud: entraProvider.audience,
        tid: 'tenant-uuid',
        oid: 'oid-mallory',
        sub: 'sub-mallory',
        email: 'admin@example.com',
        name: 'Mallory',
        nonce: 'nonce-123',
        exp: nowSec + 300,
      },
      rsaPair.privateKey,
      'RS256'
    );
    const unverifiedClaims = await verifyOidcIdToken(
      noEmailVerified,
      entraProvider,
      'nonce-123',
      mockFetch,
      nowSec
    );
    expect(unverifiedClaims.emailVerified).toBe(false);

    const validEs256 = await signJwt(
      { alg: 'ES256', kid: 'ec-1' },
      {
        iss: entraProvider.issuer,
        aud: entraProvider.audience,
        tid: 'tenant-uuid',
        oid: 'oid-bob',
        email: 'bob@example.com',
        nonce: 'nonce-ec',
        exp: nowSec + 300,
        groups: ['regular-group'],
      },
      ecPair.privateKey,
      'ES256'
    );
    const ecClaims = await verifyOidcIdToken(validEs256, entraProvider, 'nonce-ec', mockFetch, nowSec);
    expect(ecClaims.resolvedRole).toBe('member');

    // Group overage -> resolvedRole is null (never demote existing role!)
    const overageToken = await signJwt(
      { alg: 'RS256', kid: 'rsa-1' },
      {
        iss: entraProvider.issuer,
        aud: entraProvider.audience,
        tid: 'tenant-uuid',
        oid: 'oid-overage',
        email: 'overage@example.com',
        nonce: 'nonce-ov',
        exp: nowSec + 300,
        _claim_names: { groups: 'src1' },
      },
      rsaPair.privateKey,
      'RS256'
    );
    expect(
      (await verifyOidcIdToken(overageToken, entraProvider, 'nonce-ov', mockFetch, nowSec))
        .resolvedRole
    ).toBeNull();

    // Wrong nonce, wrong tid, wrong aud, expired, unsupported alg
    await expect(
      verifyOidcIdToken(validRs256, entraProvider, 'wrong-nonce', mockFetch, nowSec)
    ).rejects.toMatchObject({ code: 'INVALID_NONCE' });

    const wrongTid = await signJwt(
      { alg: 'RS256', kid: 'rsa-1' },
      {
        iss: entraProvider.issuer,
        aud: entraProvider.audience,
        tid: 'other-tenant',
        sub: 'x',
        email: 'x@example.com',
        nonce: 'n',
        exp: nowSec + 300,
      },
      rsaPair.privateKey,
      'RS256'
    );
    await expect(
      verifyOidcIdToken(wrongTid, entraProvider, 'n', mockFetch, nowSec)
    ).rejects.toMatchObject({ code: 'INVALID_ENTRA_TENANT' });

    const hs256Token = `${base64UrlJson({ alg: 'HS256', kid: 'rsa-1' })}.${base64UrlJson({
      iss: entraProvider.issuer,
    })}.sig`;
    await expect(
      verifyOidcIdToken(hs256Token, entraProvider, 'n', mockFetch, nowSec)
    ).rejects.toMatchObject({ code: 'UNSUPPORTED_ALG' });

    await expect(
      verifyOidcIdToken(validRs256, entraProvider, 'nonce-123', mockFetch, nowSec + 600)
    ).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' });
  });

  it('parses SCIM 2.0 User/Group payloads, Entra PATCH ops, filters, pagination, and Retraced CRUD actions', () => {
    expect(parseScimBoolean('False')).toBe(false);
    expect(parseScimBoolean('True')).toBe(true);
    expect(parseScimFilterEq('userName eq "Alice@Example.com"')).toEqual({
      attr: 'userName',
      value: 'Alice@Example.com',
    });
    expect(parseScimPagination('5', '999')).toEqual({ startIndex: 5, limit: 200, offset: 4 });

    const user = normalizeScimUserPayload({
      externalId: 'ext-1',
      userName: 'Alice@Example.com',
      name: { givenName: 'Alice', familyName: 'Smith' },
      'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User': {
        department: 'Security',
      },
      active: 'True',
    });
    expect(user).toEqual({
      externalIdpId: 'ext-1',
      email: 'alice@example.com',
      displayName: 'Alice Smith',
      givenName: 'Alice',
      familyName: 'Smith',
      department: 'Security',
      active: true,
    });

    const userResource = toScimUserResource({
      id: 'u-1',
      tenant_id: 't-1',
      idp_issuer: 'https://idp.example',
      external_idp_id: 'ext-1',
      email: 'alice@example.com',
      display_name: 'Alice Smith',
      given_name: 'Alice',
      family_name: 'Smith',
      department: 'Security',
      status: 'active',
      created_at: new Date('2026-12-21T00:00:00.000Z'),
      updated_at: new Date('2026-12-21T01:00:00.000Z'),
    });
    expect(userResource.name).toEqual({
      formatted: 'Alice Smith',
      givenName: 'Alice',
      familyName: 'Smith',
    });

    const minimalResource = toScimUserResource({
      id: 'u-2',
      tenant_id: 't-1',
      idp_issuer: null,
      external_idp_id: null,
      email: 'bob@example.com',
      display_name: 'Bob',
      given_name: null,
      family_name: null,
      department: null,
      status: 'active',
      created_at: new Date('2026-12-21T00:00:00.000Z'),
      updated_at: new Date('2026-12-21T00:00:00.000Z'),
    });
    expect(minimalResource.name).toEqual({ formatted: 'Bob' });

    const userPatch = parseScimUserPatch({
      Operations: [
        { op: 'Replace', path: 'active', value: 'False' },
        { op: 'replace', value: { displayName: 'Alice Updated' } },
      ],
    });
    expect(userPatch).toEqual({ active: false, displayName: 'Alice Updated' });

    // Partial name.givenName PATCH must NOT overwrite displayName
    expect(
      parseScimUserPatch({
        Operations: [{ op: 'Replace', path: 'name.givenName', value: 'Updated' }],
      })
    ).toEqual({ givenName: 'Updated' });

    expect(
      parseScimUserPatch({
        Operations: [
          { op: 'Remove', path: 'name.familyName' },
          { op: 'Replace', path: 'name.givenName', value: 'Alicia' },
        ],
      })
    ).toEqual({ givenName: 'Alicia', familyName: null });

    expect(
      parseScimUserPatch({
        Operations: [{ op: 'replace', path: 'name', value: { givenName: 'A', familyName: 'B' } }],
      })
    ).toEqual({ givenName: 'A', familyName: 'B' });

    expect(
      parseScimUserPatch({
        Operations: [{ op: 'replace', value: { name: { givenName: 'C', familyName: 'D' } } }],
      })
    ).toEqual({ givenName: 'C', familyName: 'D', displayName: 'C D' });

    expect(
      parseScimUserPatch({
        Operations: [{ op: 'remove', path: 'name' }],
      })
    ).toEqual({ givenName: null, familyName: null });

    // Sequential name replacements apply in operation order (later op overwrites earlier formatted/displayName)
    expect(
      parseScimUserPatch({
        Operations: [
          { op: 'replace', value: { name: { formatted: 'First Name', givenName: 'First' } } },
          { op: 'replace', value: { name: { formatted: 'Final Name', givenName: 'Final' } } },
        ],
      })
    ).toEqual({ givenName: 'Final', displayName: 'Final Name' });

    // Same-operation displayName takes precedence over name.formatted regardless of key order
    expect(
      parseScimUserPatch({
        Operations: [
          {
            op: 'replace',
            value: {
              name: { formatted: 'Name Formatted', givenName: 'G' },
              displayName: 'Explicit Display',
            },
          },
        ],
      })
    ).toEqual({ givenName: 'G', displayName: 'Explicit Display' });

    expect(
      parseScimUserPatch({
        Operations: [
          { op: 'replace', path: 'name.formatted', value: 'First Formatted' },
          { op: 'replace', path: 'name.formatted', value: 'Final Formatted' },
        ],
      })
    ).toEqual({ displayName: 'Final Formatted' });

    const group = normalizeScimGroupPayload({
      externalId: 'grp-ext-1',
      displayName: 'Engineering',
      members: [{ value: 'u-1' }, { value: 'u-2' }, { value: 'u-1' }],
    });
    expect(group.memberIds).toEqual(['u-1', 'u-2']);

    const groupPatch = parseScimGroupPatch({
      Operations: [
        { op: 'Add', path: 'members', value: [{ value: 'u-3' }] },
        { op: 'Remove', path: 'members[value eq "u-1"]' },
      ],
    });
    expect(groupPatch.addMemberIds).toEqual(['u-3']);
    expect(groupPatch.removeMemberIds).toEqual(['u-1']);

    // Ordered ops after replace MUST mutate replaceMembers consistently
    const replaceThenEdit = parseScimGroupPatch({
      Operations: [
        { op: 'replace', path: 'members', value: [{ value: 'u-1' }, { value: 'u-2' }] },
        { op: 'remove', path: 'members[value eq "u-1"]' },
        { op: 'add', value: { members: [{ value: 'u-3' }] } },
        { op: 'remove', value: { members: [{ value: 'u-2' }] } },
        { op: 'add', path: 'members[value eq "u-4"]' },
      ],
    });
    expect(replaceThenEdit.replaceMembers).toEqual(['u-3', 'u-4']);

    const actions = [
      'user.jit_provision',
      'auth.oidc_login',
      'scim.token_created',
      'scim.user_created',
      'scim.group_created',
      'user.role_sync',
      'auth.sso_domain_blocked',
      'auth.login_suspended_blocked',
      'auth.account_link_conflict',
      'auth.token_exchange_failed',
      'auth.oidc_verification_failed',
      'scim.token_rotated',
      'scim.user_updated',
      'scim.user_suspended',
      'scim.group_updated',
      'auth.logout',
      'scim.token_revoked',
      'scim.user_deleted',
      'scim.group_deleted',
    ];
    for (const action of actions) {
      expect(resolveRetracedCrud(action), `missing Retraced CRUD for ${action}`).toBeDefined();
    }
  });
});
