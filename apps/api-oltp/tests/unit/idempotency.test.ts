import { describe, expect, it } from 'vitest';
import { ROUTE_CONCURRENCY_CONTRACTS } from '../../src/security/concurrency-contracts.js';
import { ROUTE_IDEMPOTENCY_CONTRACTS } from '../../src/security/idempotency-contracts.js';
import { REQUEST_CONTRACTS } from '../../src/security/request-contracts.js';
import {
  canonicalIdempotencyPayloadHash,
  parseOptionalIdempotencyKeyFromHeader,
  parseOptionalIdempotencyKeyFromHeaderOrBody,
} from '../../src/security/idempotency.js';

describe('idempotency key parser & payload hash (C-07b / Issue #63)', () => {
  it('accepts omitted or blank header as undefined', () => {
    expect(parseOptionalIdempotencyKeyFromHeader(undefined)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('')).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('   \t  ')).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('accepts 1..128 printable non-whitespace ASCII characters and trims outer whitespace', () => {
    const maxKey = 'a'.repeat(128);
    expect(parseOptionalIdempotencyKeyFromHeader(maxKey)).toEqual({
      ok: true,
      value: maxKey,
    });
    expect(parseOptionalIdempotencyKeyFromHeader('  req-01_ABC:xyz!  ')).toEqual({
      ok: true,
      value: 'req-01_ABC:xyz!',
    });
  });

  it('rejects length >= 129, internal whitespace, control characters, and non-ASCII', () => {
    expect(parseOptionalIdempotencyKeyFromHeader('a'.repeat(129))).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc def')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\ndef')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\x00def')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('abc\x7fdef')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeader('キー123')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
  });

  it('handles header and body idempotencyKey agreement, fallback, and mismatch', () => {
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, undefined)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-1', undefined)).toEqual({
      ok: true,
      value: 'k-1',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 'k-2')).toEqual({
      ok: true,
      value: 'k-2',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-same', '  k-same  ')).toEqual({
      ok: true,
      value: 'k-same',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody('k-a', 'k-b')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 12345)).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, 'bad key')).toMatchObject({
      ok: false,
      code: 'INVALID_REQUEST',
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, null)).toEqual({
      ok: true,
      value: undefined,
    });
    expect(parseOptionalIdempotencyKeyFromHeaderOrBody(undefined, '')).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('distinguishes expectedVersion omitted vs 0 and expiresAtProvided true vs false', () => {
    const hOmitted = canonicalIdempotencyPayloadHash({
      expectedVersion: 'omitted',
      expiresAtProvided: false,
      expiresAt: null,
    });
    const hZero = canonicalIdempotencyPayloadHash({
      expectedVersion: 0,
      expiresAtProvided: false,
      expiresAt: null,
    });
    const hExpiresNull = canonicalIdempotencyPayloadHash({
      expectedVersion: 0,
      expiresAtProvided: true,
      expiresAt: null,
    });
    expect(hOmitted).not.toBe(hZero);
    expect(hZero).not.toBe(hExpiresNull);
    expect(hOmitted).toMatch(/^[0-9a-f]{64}$/);
  });

  it('maintains 1:1 parity between ROUTE_IDEMPOTENCY_CONTRACTS and ROUTE_CONCURRENCY_CONTRACTS (all 102 mutating routes)', () => {
    const concurrencyKeys = [...ROUTE_CONCURRENCY_CONTRACTS.keys()].sort();
    const idempotencyKeys = [...ROUTE_IDEMPOTENCY_CONTRACTS.keys()].sort();
    expect(idempotencyKeys).toEqual(concurrencyKeys);
    expect(idempotencyKeys.length).toBe(102);

    const categoryCounts = new Map<string, number>();
    for (const contract of ROUTE_IDEMPOTENCY_CONTRACTS.values()) {
      categoryCounts.set(contract.category, (categoryCounts.get(contract.category) ?? 0) + 1);
    }
    expect(Object.fromEntries([...categoryCounts.entries()].sort())).toEqual({
      cas_version_guarded: 33,
      domain_key_required: 6,
      idempotency_key_optional_or_unique: 8,
      idempotency_key_required: 13,
      read_only_or_stateless_or_reconcile: 16,
      state_transition_or_unique_guarded: 26,
    });

    // Cross-check ALL 13 idempotency_key_required and 6 domain_key_required entries against REQUEST_CONTRACTS (Codex R1 P2-5 & R2 P2-03)
    const structuredEntries = [...ROUTE_IDEMPOTENCY_CONTRACTS.entries()].filter(
      ([, c]) => c.category === 'idempotency_key_required' || c.category === 'domain_key_required'
    );
    expect(structuredEntries.length).toBe(19);
    for (const [route, contract] of structuredEntries) {
      expect(contract.acceptedKeySources?.length, `missing acceptedKeySources for ${route}`).toBeGreaterThan(0);
      const rc = REQUEST_CONTRACTS.get(route);
      expect(rc, `missing REQUEST_CONTRACTS entry for ${route}`).toBeDefined();
      const allowedBody = rc?.body?.allowedKeys;
      const expectsBodyIdem = contract.acceptedKeySources!.includes('body.idempotencyKey');
      const expectsBodyOpId = contract.acceptedKeySources!.includes('body.operationId');
      const expectsBodySubId = contract.acceptedKeySources!.includes('body.submissionId');
      expect(Boolean(allowedBody?.has('idempotencyKey')), `${route} body.idempotencyKey`).toBe(expectsBodyIdem);
      expect(Boolean(allowedBody?.has('operationId')), `${route} body.operationId`).toBe(expectsBodyOpId);
      expect(Boolean(allowedBody?.has('submissionId')), `${route} body.submissionId`).toBe(expectsBodySubId);
      if (contract.category === 'idempotency_key_required') {
        expect(contract.action?.trim().length, `missing action for ${route}`).toBeGreaterThan(0);
        expect(contract.replayStatuses?.length, `missing replayStatuses for ${route}`).toBeGreaterThan(0);
      }
    }
    const requiredKeyRoutes = [...ROUTE_IDEMPOTENCY_CONTRACTS.entries()]
      .filter(([, contract]) => contract.category === 'idempotency_key_required')
      .map(([route]) => route)
      .sort();
    expect(requiredKeyRoutes).toEqual([
      'DELETE /api/permissions/:permissionId',
      'PATCH /api/permissions/:permissionId',
      'POST /api/admin/scim-tokens',
      'POST /api/api-tokens',
      'POST /api/notes/:fileId/attachments',
      'POST /api/permissions',
      'POST /api/share-grants/:grantId/revoke',
      'POST /v1/oltp/admin/scim-tokens',
      'POST /v1/oltp/api-tokens',
      'POST /v1/oltp/governance/legal-holds',
      'POST /v1/oltp/governance/retention-policies',
      'POST /v1/oltp/governance/share-grants/:grantId/revoke',
      'POST /v1/oltp/notes/:fileId/attachments',
    ]);
    const requiredMetaTable = Object.fromEntries(
      requiredKeyRoutes.map((route) => {
        const c = ROUTE_IDEMPOTENCY_CONTRACTS.get(route)!;
        return [
          route,
          {
            action: c.action,
            acceptedKeySources: c.acceptedKeySources,
            replayStatuses: c.replayStatuses,
            secretSafe: c.secretSafe === true,
          },
        ];
      })
    );
    expect(requiredMetaTable).toEqual({
      'DELETE /api/permissions/:permissionId': {
        action: 'permission.revoke',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'PATCH /api/permissions/:permissionId': {
        action: 'permission.update',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /api/admin/scim-tokens': {
        action: 'scim_token.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: true,
      },
      'POST /api/api-tokens': {
        action: 'api_token.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: true,
      },
      'POST /api/notes/:fileId/attachments': {
        action: 'note.attachment.upload',
        acceptedKeySources: ['header'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /api/permissions': {
        action: 'permission.grant_or_update',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [201, 200],
        secretSafe: false,
      },
      'POST /api/share-grants/:grantId/revoke': {
        action: 'share_grant.revoke',
        acceptedKeySources: ['header'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /v1/oltp/admin/scim-tokens': {
        action: 'scim_token.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: true,
      },
      'POST /v1/oltp/api-tokens': {
        action: 'api_token.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: true,
      },
      'POST /v1/oltp/governance/legal-holds': {
        action: 'legal_hold.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /v1/oltp/governance/retention-policies': {
        action: 'retention_policy.create',
        acceptedKeySources: ['header', 'body.idempotencyKey'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /v1/oltp/governance/share-grants/:grantId/revoke': {
        action: 'share_grant.revoke',
        acceptedKeySources: ['header'],
        replayStatuses: [200],
        secretSafe: false,
      },
      'POST /v1/oltp/notes/:fileId/attachments': {
        action: 'note.attachment.upload',
        acceptedKeySources: ['header'],
        replayStatuses: [200],
        secretSafe: false,
      },
    });
    expect(ROUTE_IDEMPOTENCY_CONTRACTS.get('POST /api/governance/events')?.acceptedKeySources).toEqual([
      'header',
      'body.idempotencyKey',
    ]);
    expect(ROUTE_IDEMPOTENCY_CONTRACTS.get('POST /v1/oltp/governance/events')?.acceptedKeySources).toEqual([
      'header',
      'body.idempotencyKey',
    ]);
    expect(ROUTE_IDEMPOTENCY_CONTRACTS.get('POST /api/files/upload-init')?.category).toBe(
      'idempotency_key_optional_or_unique'
    );
    const webUploadInitKeys = REQUEST_CONTRACTS.get('POST /api/files/upload-init')?.body?.allowedKeys;
    expect(webUploadInitKeys?.has('operationId')).toBe(true);
    expect(webUploadInitKeys?.has('idempotencyKey')).toBe(false);
    expect(ROUTE_IDEMPOTENCY_CONTRACTS.get('POST /v1/oltp/sync/uploads/init')?.category).toBe(
      'cas_version_guarded'
    );
    const syncUploadInitKeys = REQUEST_CONTRACTS.get('POST /v1/oltp/sync/uploads/init')?.body?.allowedKeys;
    expect(syncUploadInitKeys?.has('operationId')).toBe(false);
    expect(syncUploadInitKeys?.has('idempotencyKey')).toBe(false);

    const secretSafeRoutes = [...ROUTE_IDEMPOTENCY_CONTRACTS.entries()]
      .filter(([, contract]) => contract.secretSafe === true)
      .map(([route]) => route)
      .sort();
    expect(secretSafeRoutes).toEqual([
      'POST /api/admin/scim-tokens',
      'POST /api/api-tokens',
      'POST /v1/oltp/admin/scim-tokens',
      'POST /v1/oltp/api-tokens',
    ]);

    for (const [route, contract] of ROUTE_IDEMPOTENCY_CONTRACTS.entries()) {
      expect(contract.keyMechanism.trim().length, `empty keyMechanism for ${route}`).toBeGreaterThan(0);
      expect(contract.replayBehavior.trim().length, `empty replayBehavior for ${route}`).toBeGreaterThan(0);
    }
  });
});
