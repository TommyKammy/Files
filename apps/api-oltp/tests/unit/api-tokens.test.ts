import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  API_TOKEN_SCOPES,
  extractApiTokenFromAuthHeader,
  formatApiTokenPermissionSummary,
  intersectCapabilitiesWithTokenScopes,
  isApiTokenBearerAttempt,
  resolveApiTokenRouteRequirement,
  tokenHasAnyScope,
  validateCreateApiTokenInput,
} from '../../src/domain/api-tokens.js';
import { capabilitiesForRole } from '../../src/domain/capabilities.js';
import {
  signDeliveryTicket,
  verifyDeliveryTicket,
} from '../../src/domain/data-plane-ticket.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import { authorize } from '@accesskit/core';
import { compileTenantAccessKitBundle, toPrincipalSnapshot } from '../../src/security/accesskit-policy.js';
import { normalizeHttpRoute, sanitizeTelemetryAttributes } from '../../src/observability/telemetry-sanitizer.js';
import { listFileVersions } from '../../src/repositories/api-token-repository.js';

describe('Issue #1: Scoped API tokens domain contract, route matrix, capability ceiling, and observability', () => {
  it('validates create inputs strictly (rejects empty scope/folders, legacy scopes, unknown fields, and out-of-range expiry)', () => {
    const valid = validateCreateApiTokenInput({
      name: 'Daily Report Reader',
      purpose: 'Read version metadata in folder A',
      scopes: ['folders:read', 'files:versions:read'],
      folderIds: ['folder-a', 'folder-a'],
      includeSubfolders: true,
      expiresInDays: 30,
    });
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.value.folderIds).toEqual(['folder-a']);
      expect(valid.value.includeSubfolders).toBe(true);
    }

    // Empty scopes / folders rejected (never treated as "all")
    expect(
      validateCreateApiTokenInput({
        name: 'Bad',
        scopes: [],
        folderIds: ['folder-a'],
        expiresInDays: 7,
      })
    ).toMatchObject({ ok: false, code: 'INVALID_TOKEN_SCOPES' });

    expect(
      validateCreateApiTokenInput({
        name: 'Bad',
        scopes: ['folders:read'],
        folderIds: [],
        expiresInDays: 7,
      })
    ).toMatchObject({ ok: false, code: 'INVALID_FOLDER_IDS' });

    // Legacy scopes rejected with explicit migration guidance (no silent auto-expansion)
    for (const legacy of ['files:read', 'files:write', 'folders:write']) {
      const res = validateCreateApiTokenInput({
        name: 'Legacy',
        scopes: [legacy],
        folderIds: ['folder-a'],
        expiresInDays: 7,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe('LEGACY_SCOPE_NOT_ALLOWED');
      }
    }

    // Unknown field rejected
    expect(
      validateCreateApiTokenInput({
        name: 'Unknown',
        scopes: ['folders:read'],
        folderIds: ['folder-a'],
        expiresInDays: 7,
        tenantId: 'other-tenant',
      })
    ).toMatchObject({ ok: false, code: 'UNKNOWN_FIELD' });

    // Expiry bounds
    expect(
      validateCreateApiTokenInput({
        name: 'BadExp',
        scopes: ['folders:read'],
        folderIds: ['folder-a'],
        expiresInDays: 0,
      })
    ).toMatchObject({ ok: false, code: 'INVALID_EXPIRES_IN_DAYS' });

    expect(
      validateCreateApiTokenInput({
        name: 'BadExp',
        scopes: ['folders:read'],
        folderIds: ['folder-a'],
        expiresInDays: 366,
      })
    ).toMatchObject({ ok: false, code: 'INVALID_EXPIRES_IN_DAYS' });
  });

  it('enforces default-deny route-scope allow-list matrix', () => {
    // Allowed routes
    expect(resolveApiTokenRouteRequirement('GET', '/v1/oltp/auth/me')?.anyOf).toEqual([]);
    expect(resolveApiTokenRouteRequirement('GET', '/api/auth/me')?.anyOf).toEqual([]);
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/authz/check')?.anyOf).toEqual([]);
    expect(resolveApiTokenRouteRequirement('GET', '/v1/oltp/folders')?.anyOf).toEqual(['folders:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/api/folders/f1/children')?.anyOf).toEqual(['folders:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/api/search')?.anyOf).toEqual(['search:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/api/files/file-1')?.anyOf).toEqual(['files:metadata:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/api/files/file-1/versions')?.anyOf).toEqual(['files:versions:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/v1/oltp/files/file-1/versions')?.anyOf).toEqual(['files:versions:read']);
    expect(resolveApiTokenRouteRequirement('GET', '/api/files/file-1/content-url')?.anyOf).toEqual(['files:content:read']);
    expect(resolveApiTokenRouteRequirement('POST', '/v1/oltp/files/file-1/delivery-ticket')?.anyOf).toEqual(['files:content:read']);
    expect(resolveApiTokenRouteRequirement('POST', '/api/files/upload-init')?.anyOf).toEqual([
      'files:create',
      'files:version:create',
    ]);

    // Explicitly denied routes (share/delete/restore/ACL/admin/governance/token self-mgmt/notes/timeline)
    const deniedRoutes: Array<[string, string]> = [
      ['POST', '/api/api-tokens'],
      ['GET', '/api/api-tokens'],
      ['DELETE', '/api/api-tokens/tok-1'],
      ['POST', '/v1/oltp/api-tokens'],
      ['DELETE', '/v1/oltp/api-tokens/tok-1'],
      ['POST', '/api/permissions'],
      ['DELETE', '/api/permissions/perm-1'],
      ['POST', '/api/folders'],
      ['PATCH', '/api/folders/f1'],
      ['DELETE', '/api/folders/f1'],
      ['PATCH', '/api/files/file-1'],
      ['DELETE', '/api/files/file-1'],
      ['DELETE', '/v1/oltp/files/file-1/purge'],
      ['GET', '/api/shared-items'],
      ['GET', '/v1/oltp/governance/approvals'],
      ['GET', '/v1/oltp/storage/stats'],
      ['POST', '/v1/oltp/storage/stats/reconcile'],
      ['GET', '/v1/oltp/audit/events'],
      ['GET', '/v1/oltp/admin/scim-tokens'],
      ['GET', '/api/notes/n1'],
      ['GET', '/api/items/file/f1/timeline'],
    ];
    for (const [method, p] of deniedRoutes) {
      expect(resolveApiTokenRouteRequirement(method, p)).toBeNull();
    }

    expect(tokenHasAnyScope(['files:versions:read'], ['files:content:read'])).toBe(false);
    expect(tokenHasAnyScope(['files:versions:read'], ['files:versions:read'])).toBe(true);
    expect(tokenHasAnyScope(['files:versions:read'], [])).toBe(true);
  });

  it('caps effective capabilities strictly below token scopes even when issuer holds owner role', () => {
    const ownerCaps = capabilitiesForRole('owner');
    const versionReadOnly = intersectCapabilitiesWithTokenScopes(ownerCaps, ['files:versions:read']);
    expect(versionReadOnly).toEqual(['item.preview']);
    expect(versionReadOnly).not.toContain('item.download');
    expect(versionReadOnly).not.toContain('item.upload_new');
    expect(versionReadOnly).not.toContain('item.upload_version');
    expect(versionReadOnly).not.toContain('item.delete');
    expect(versionReadOnly).not.toContain('share.external');
    expect(versionReadOnly).not.toContain('permission.manage');

    const createOnly = intersectCapabilitiesWithTokenScopes(ownerCaps, ['files:create']);
    expect(createOnly).toEqual(['item.upload_new']);

    // Even with ALL 7 scopes enabled, destructive/admin/ACL/share caps are excluded.
    const allTokenCaps = intersectCapabilitiesWithTokenScopes(ownerCaps, API_TOKEN_SCOPES);
    expect(allTokenCaps).not.toContain('item.delete');
    expect(allTokenCaps).not.toContain('item.move');
    expect(allTokenCaps).not.toContain('share.external');
    expect(allTokenCaps).not.toContain('permission.manage');
    expect(allTokenCaps).not.toContain('trash.restore');
  });

  it('recognizes fls_ Bearer tokens strictly and signs apiTokenId inside delivery tickets', () => {
    expect(isApiTokenBearerAttempt('Bearer fls_abc123')).toBe(true);
    expect(isApiTokenBearerAttempt('Bearer other_abc123')).toBe(false);
    expect(extractApiTokenFromAuthHeader('Bearer fls_abcdefghijklmnopqrstuv')).toBe(
      'fls_abcdefghijklmnopqrstuv'
    );
    expect(extractApiTokenFromAuthHeader('Bearer FLS_abcdefghijklmnopqrstuv')).toBeNull();
    expect(extractApiTokenFromAuthHeader('Bearer fls_short')).toBeNull();

    const secret = 'test-data-plane-secret-at-least-32-bytes-long!';
    const now = Math.floor(Date.now() / 1000);
    const ticket = signDeliveryTicket(
      {
        v: 1,
        jti: crypto.randomUUID(),
        tenantId: 't1',
        actorId: 'u1',
        actorEmail: 'u1@example.com',
        fileId: 'f1',
        fileVersion: '1',
        authzEpoch: '1:1',
        intent: 'download',
        apiTokenId: 'tok-123',
        exp: now + 60,
      },
      secret
    );
    const verified = verifyDeliveryTicket(ticket, secret, now);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.payload.apiTokenId).toBe('tok-123');
    }

    // Tampering payload invalidates HMAC
    const parts = ticket.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({
        ...JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')),
        apiTokenId: null,
      }),
      'utf8'
    ).toString('base64url');
    expect(verifyDeliveryTicket(`${parts[0]}.${tamperedPayload}.${parts[2]}`, secret, now)).toEqual({
      ok: false,
      code: 'INVALID_TICKET',
    });
  });

  it('normalizes telemetry routes and maps api_token audit actions to Retraced CRUD', () => {
    expect(normalizeHttpRoute('GET', '/api/api-tokens')).toBe('/api/api-tokens');
    expect(normalizeHttpRoute('GET', '/api/api-tokens/tok-1')).toBe('/api/api-tokens/:tokenId');
    expect(normalizeHttpRoute('POST', '/api/api-tokens/tok-1/rotate')).toBe('/api/api-tokens/:tokenId/rotate');
    expect(normalizeHttpRoute('GET', '/api/files/f-1/versions')).toBe('/api/files/:fileId/versions');
    expect(normalizeHttpRoute('GET', '/v1/oltp/api-tokens')).toBe('/v1/oltp/api-tokens');
    expect(normalizeHttpRoute('GET', '/v1/oltp/api-tokens/tok-1')).toBe('/v1/oltp/api-tokens/:tokenId');
    expect(normalizeHttpRoute('POST', '/v1/oltp/api-tokens/tok-1/rotate')).toBe('/v1/oltp/api-tokens/:tokenId/rotate');
    expect(normalizeHttpRoute('GET', '/v1/oltp/files/f-1/versions')).toBe('/v1/oltp/files/:fileId/versions');

    const now = new Date();
    const baseEvent = (eventType: string) => ({
      id: 'ev-1',
      tenant_id: 't1',
      operation_id: 'op-1',
      event_type: eventType,
      sink: 'retraced',
      payload_json: { status: 'allowed', actorId: 'u1', targetType: 'api_token', targetId: 'tok-1' },
      status: 'pending' as const,
      attempts: 0,
      max_attempts: 3,
      lease_token: null,
      lease_expires_at: null,
      available_at: now,
      last_error: null,
      scope_snapshot_json: {
        tenantId: 't1',
        actorId: 'u1',
        targetType: 'api_token',
        targetId: 'tok-1',
        capturedAt: now.toISOString(),
      },
      delivered_ref: null,
      created_at: now,
      delivered_at: null,
    });

    const extractCrud = (eventType: string) => {
      const built = buildRetracedEventPayload(baseEvent(eventType));
      expect(built.ok).toBe(true);
      return built.ok ? built.payload.crud : undefined;
    };
    expect(extractCrud('api_token.created')).toBe('c');
    expect(extractCrud('api_token.rotated')).toBe('u');
    expect(extractCrud('api_token.revoked')).toBe('d');
    expect(extractCrud('api_token.access.denied')).toBe('r');

    const summary = formatApiTokenPermissionSummary({
      scopes: ['files:versions:read'],
      folderIds: ['fa'],
      includeSubfolders: false,
      expiresAt: '2027-01-01T00:00:00.000Z',
    });
    expect(summary.folderCount).toBe(1);
    expect(summary.excludedOperations).toContain('api_token_management');
  });

  it('redacts bare fls_ tokens in telemetry values and enforces AccessKit eqPrincipalId + rotate rules', () => {
    const rawCred = `fls_${'a'.repeat(40)}`;
    const sanitized = sanitizeTelemetryAttributes({
      note: `leaked credential ${rawCred} inside message`,
      safe: 'ok',
    });
    expect(String(sanitized.note ?? '')).not.toContain(rawCred);
    expect(sanitized.safe).toBe('ok');

    const bundle = compileTenantAccessKitBundle('t-accesskit-unit', { bypassCache: true });
    const memberA = toPrincipalSnapshot(
      {
        id: 'u-member-a',
        tenantId: 't-accesskit-unit',
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      '1:1'
    );
    const admin = toPrincipalSnapshot(
      {
        id: 'u-admin',
        tenantId: 't-accesskit-unit',
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      },
      '1:1'
    );
    const tokenOfB = {
      type: 'api_token',
      id: 'tok-b',
      tenantId: 't-accesskit-unit',
      version: '1',
      attributes: { ownerId: 'u-member-b', revoked: false },
    };
    const tokenOfARevoked = {
      type: 'api_token',
      id: 'tok-a-rev',
      tenantId: 't-accesskit-unit',
      version: '1',
      attributes: { ownerId: 'u-member-a', revoked: true },
    };
    const tokenOfAActive = {
      type: 'api_token',
      id: 'tok-a-act',
      tenantId: 't-accesskit-unit',
      version: '1',
      attributes: { ownerId: 'u-member-a', revoked: false },
    };

    // Member cannot read/revoke/rotate another member's token
    expect(authorize(bundle.compiled, { principal: memberA, resource: tokenOfB, action: 'api_token_read', expectedAccessEpoch: '1:1' }).outcome).toBe('deny');
    expect(authorize(bundle.compiled, { principal: memberA, resource: tokenOfB, action: 'api_token_revoke', expectedAccessEpoch: '1:1' }).outcome).toBe('deny');
    expect(authorize(bundle.compiled, { principal: memberA, resource: tokenOfB, action: 'api_token_rotate', expectedAccessEpoch: '1:1' }).outcome).toBe('deny');
    // Admin can read/revoke another user's token, but CANNOT rotate it
    expect(authorize(bundle.compiled, { principal: admin, resource: tokenOfB, action: 'api_token_read', expectedAccessEpoch: '1:1' }).outcome).toBe('allow');
    expect(authorize(bundle.compiled, { principal: admin, resource: tokenOfB, action: 'api_token_revoke', expectedAccessEpoch: '1:1' }).outcome).toBe('allow');
    expect(authorize(bundle.compiled, { principal: admin, resource: tokenOfB, action: 'api_token_rotate', expectedAccessEpoch: '1:1' }).outcome).toBe('deny');
    // Owner can rotate active token, denied on revoked token
    expect(authorize(bundle.compiled, { principal: memberA, resource: tokenOfAActive, action: 'api_token_rotate', expectedAccessEpoch: '1:1' }).outcome).toBe('allow');
    expect(authorize(bundle.compiled, { principal: memberA, resource: tokenOfARevoked, action: 'api_token_rotate', expectedAccessEpoch: '1:1' }).outcome).toBe('deny');
  });

  it('listFileVersions fails closed with FILE_NOT_FOUND when file row is missing (api-token-repository.ts:1251)', async () => {
    const executedQueries: unknown[] = [];
    const fakeExec = {
      transformQuery: (n: unknown) => n,
      compileQuery: () => ({ sql: '', parameters: [], query: {} }),
      executeQuery: async (q: unknown) => {
        executedQueries.push(q);
        return { rows: [] };
      },
    };
    const fakeTx = {
      getExecutor: () => fakeExec,
      executeQuery: async (q: unknown) => {
        executedQueries.push(q);
        return { rows: [] };
      },
      selectFrom: () => ({
        select: () => ({
          where: function () { return this; },
          executeTakeFirst: async () => undefined,
        }),
      }),
    };
    const fakeDb = {
      transaction: () => ({
        execute: async (fn: (tx: unknown) => Promise<unknown>) => fn(fakeTx),
      }),
    };
    await expect(
      listFileVersions(
        {
          ...fakeDb,
          executeQuery: async () => ({ rows: [] }),
        } as never,
        {
          id: 'u1',
          tenantId: 't1',
          email: 'u1@example.test',
          role: 'member',
          userType: 'member',
          status: 'active',
          apiToken: {
            id: 'tok-1',
            tokenPrefix: 'fls_test',
            scopes: ['files:versions:read'],
            folderIds: ['fld-1'],
            includeSubfolders: false,
            expiresAt: '2027-01-01T00:00:00.000Z',
          },
        },
        'missing-file'
      )
    ).rejects.toThrow(/File not found/);
    // withTenantTransaction issues set_config once; verify no follow-up query runs for resolveTargetAccess/token checks.
    expect(executedQueries.length).toBeLessThanOrEqual(1);
  });
});
