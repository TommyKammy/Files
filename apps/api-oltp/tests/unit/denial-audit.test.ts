import { describe, expect, it } from 'vitest';
import { REQUEST_CONTRACTS } from '../../src/security/request-contracts.js';
import {
  emitSecurityOperationalLog,
  extractRequestTargetContext,
  extractRouteTemplateParams,
  extractValidatedTargetIds,
  isTargetIdKey,
  MAX_AUDIT_TARGET_IDS,
  resolveRouteDenialOperation,
  ROUTE_DENIAL_OPERATIONS,
  sanitizeDenialReasonCode,
  validateTargetId,
} from '../../src/security/denial-audit.js';
import { resolveRetracedCrud } from '../../src/observability/retraced-publisher.js';

describe('C-06c denial-audit (Issue #45)', () => {
  it('covers 100% of REQUEST_CONTRACTS routes 1-to-1 with zero missing or stale entries and valid Retraced CRUD mapping', () => {
    const missing: string[] = [];
    for (const key of REQUEST_CONTRACTS.keys()) {
      if (!ROUTE_DENIAL_OPERATIONS.has(key)) missing.push(key);
    }
    const stale: string[] = [];
    for (const key of ROUTE_DENIAL_OPERATIONS.keys()) {
      if (!REQUEST_CONTRACTS.has(key)) stale.push(key);
    }
    expect(missing, `missing denial op routes: ${missing.join(', ')}`).toEqual([]);
    expect(stale, `stale denial op routes: ${stale.join(', ')}`).toEqual([]);

    for (const [routeKey, op] of ROUTE_DENIAL_OPERATIONS.entries()) {
      expect(op.operationKind === 'read' || op.operationKind === 'write', routeKey).toBe(true);
      expect(op.action.length, routeKey).toBeGreaterThan(0);
      expect(op.targetType.length, routeKey).toBeGreaterThan(0);
      const crud = resolveRetracedCrud(op.action);
      expect(['c', 'r', 'u', 'd'], `invalid retraced CRUD for ${routeKey} (${op.action})`).toContain(crud);
      if (op.operationKind === 'read') {
        expect(crud, `read op ${routeKey} (${op.action}) should map to 'r'`).toBe('r');
      } else {
        expect(['u', 'd', 'c'], `write op ${routeKey} (${op.action}) should not map to 'r'`).toContain(crud);
      }
    }

    // Confirm download/upload/share/delete/move are clearly distinguished.
    expect(resolveRouteDenialOperation('GET', '/api/files/:fileId').action).toBe('file.read_denied');
    expect(resolveRouteDenialOperation('GET', '/api/files/:fileId/content').action).toBe('file.download_denied');
    expect(resolveRouteDenialOperation('POST', '/api/files/upload-init').action).toBe('file.upload_denied');
    expect(resolveRouteDenialOperation('POST', '/api/permissions').action).toBe('permission.share_denied');
    expect(resolveRouteDenialOperation('DELETE', '/api/files/:fileId').action).toBe('file.delete_denied');
    expect(resolveRouteDenialOperation('POST', '/api/folders/:folderId/move').action).toBe('folder.move_denied');
    expect(resolveRouteDenialOperation('POST', '/v1/oltp/folders/:id/move').action).toBe('folder.move_denied');
  });

  it('extracts validated single, non-id, nested, and batch target IDs without truncation or secret leakage', () => {
    expect(isTargetIdKey('id')).toBe(true);
    expect(isTargetIdKey('folderId')).toBe(true);
    expect(isTargetIdKey('targetParentId')).toBe(true);
    expect(isTargetIdKey('fileIds')).toBe(true);
    expect(isTargetIdKey('tokenId')).toBe(true);
    expect(isTargetIdKey('apiToken')).toBe(false);
    expect(isTargetIdKey('rawToken')).toBe(false);
    expect(isTargetIdKey('password')).toBe(false);
    expect(isTargetIdKey('state')).toBe(false);
    expect(isTargetIdKey('nonce')).toBe(false);
    expect(isTargetIdKey('codeVerifier')).toBe(false);

    const secretToken = 'fls_abcdefghijklmnopqrstuvwxyz0123456789';
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSJ9.signature1234';
    expect(validateTargetId(secretToken)).toBeNull();
    expect(validateTargetId(jwt)).toBeNull();
    expect(validateTargetId('user@example.com')).toBeNull();
    expect(validateTargetId('bad\nid')).toBeNull();
    expect(validateTargetId('ok-id_123:v1')).toBe('ok-id_123:v1');

    const extracted = extractRequestTargetContext({
      params: { folderId: 'fld-1', chunkIndex: '0', itemType: 'file' },
      url: 'http://127.0.0.1/api/folders/fld-1/move?targetId=fld-q',
      body: {
        targetParentId: 'fld-dst',
        parentId: secretToken,
        password: 'should-never-appear-id',
        token: jwt,
        items: [{ id: 'itm-1', fileId: 'fil-2' }],
        nested: { ownerId: 'usr-9' },
      },
    });
    expect(extracted.targetIds).toEqual(['fld-1', 'fld-q', 'fld-dst', 'itm-1', 'fil-2', 'usr-9']);
    expect(JSON.stringify(extracted)).not.toContain(secretToken);
    expect(JSON.stringify(extracted)).not.toContain(jwt);
    expect(JSON.stringify(extracted)).not.toContain('should-never-appear');

    // Batch arrays up to route limits (500+) keep 100% of IDs.
    const batchIds = Array.from({ length: 500 }, (_, i) => `file-${String(i).padStart(4, '0')}`);
    const batchExtracted = extractValidatedTargetIds({ body: { fileIds: batchIds } });
    expect(batchExtracted).toHaveLength(500);
    expect(batchExtracted[0]).toBe('file-0000');
    expect(batchExtracted[499]).toBe('file-0499');
    expect(MAX_AUDIT_TARGET_IDS).toBeGreaterThanOrEqual(1_000);
  });

  it('sanitizes reason codes and operational log entries without leaking secrets', () => {
    expect(sanitizeDenialReasonCode('FORBIDDEN')).toBe('FORBIDDEN');
    expect(sanitizeDenialReasonCode('fls_abcdefghijklmnopqrstuvwxyz012345')).toBe('FORBIDDEN');
    expect(sanitizeDenialReasonCode('bad\nreason')).toBe('FORBIDDEN');

    const captured: Array<Record<string, unknown>> = [];
    const entry = emitSecurityOperationalLog(
      {
        event: 'security.auth_credential_rejected',
        routeTemplate: '/api/files/:fileId',
        method: 'GET',
        credentialKind: 'api_token',
        reasonCode: 'fls_abcdefghijklmnopqrstuvwxyz012345',
        correlationId: 'corr-op-1',
      },
      (e) => captured.push(e)
    );
    expect(captured).toHaveLength(1);
    expect(entry).toMatchObject({
      level: 'warn',
      event: 'security.auth_credential_rejected',
      correlationId: 'corr-op-1',
      routeTemplate: '/api/files/:fileId',
      method: 'GET',
      authKind: 'api_token',
      reasonCode: 'UNKNOWN',
      count: 1,
    });
    expect(JSON.stringify(entry)).not.toContain('fls_abcdefghijklmnopqrstuvwxyz');
  });

  it('round-trips concrete paths across all 171 REQUEST_CONTRACTS routes without falling back to generic ops (P1-01, P2-04)', () => {
    for (const key of REQUEST_CONTRACTS.keys()) {
      const spaceIdx = key.indexOf(' ');
      const method = key.slice(0, spaceIdx);
      const routeTemplate = key.slice(spaceIdx + 1);
      const expectedParams: Record<string, string> = {};
      const concretePath = routeTemplate.replace(/:([A-Za-z0-9_]+)/g, (_m, name: string) => {
        const val = name === 'chunkIndex' || name === 'versionNum' ? '1' : name === 'itemType' ? 'folder' : `id-${name}`;
        expectedParams[name] = val;
        return val;
      });
      const extractedParams = extractRouteTemplateParams(routeTemplate, concretePath);
      expect(extractedParams, key).toEqual(expectedParams);

      const resolved = resolveRouteDenialOperation(method, routeTemplate);
      expect(resolved, key).toBe(ROUTE_DENIAL_OPERATIONS.get(key));
      expect(
        resolved.action === 'resource.read_denied' || resolved.action === 'resource.write_denied',
        `${key} unexpectedly hit generic fallback`
      ).toBe(false);

      const ctx = extractRequestTargetContext({
        params: {}, // Simulate pre-dispatch Hono middleware where c.req.param() is {}
        url: `http://127.0.0.1${concretePath}`,
        routeTemplate,
      });
      for (const [paramName, paramVal] of Object.entries(expectedParams)) {
        if (paramName === 'chunkIndex' || paramName === 'versionNum' || paramName === 'itemType') {
          expect(ctx.targetIds, `${key} should exclude non-id ${paramName}`).not.toContain(paramVal);
        } else {
          expect(ctx.context.params[paramName], `${key} missing param ${paramName}`).toBe(paramVal);
          expect(ctx.targetIds, `${key} missing targetId ${paramVal}`).toContain(paramVal);
        }
      }
    }
  });

  it('extracts closed-enum discriminators separately from targetIds (P1-04)', () => {
    const valid = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/timeline/:itemType/:itemId',
      url: 'http://127.0.0.1/api/timeline/folder/itm-42?targetType=file&intent=download',
      body: { targetType: 'folder', intent: 'preview' },
    });
    expect(valid.context.discriminators).toEqual({
      itemType: 'folder',
      targetType: 'file',
      intent: 'download',
    });
    expect(valid.targetIds).toEqual(['itm-42']);

    const bodyFallback = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/permissions',
      url: 'http://127.0.0.1/api/permissions',
      body: { targetType: 'folder', targetId: 'fld-7', itemType: 'file', intent: 'download' },
    });
    expect(bodyFallback.context.discriminators).toEqual({
      targetType: 'folder',
      itemType: 'file',
      intent: 'download',
    });
    expect(bodyFallback.targetIds).toEqual(['fld-7']);

    const invalid = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/timeline/:itemType/:itemId',
      url: 'http://127.0.0.1/api/timeline/admin/itm-99?targetType=tenant&intent=delete',
      body: { targetType: 'secret', itemType: 'user', intent: 'raw', conflictPolicy: 'truncate' },
    });
    expect(invalid.context.discriminators).toEqual({});
    expect(invalid.targetIds).toEqual(['itm-99']);

    const conflictDisc = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/files/upload-init',
      url: 'http://127.0.0.1/api/files/upload-init',
      body: { folderId: 'fld-1', conflictPolicy: 'new_version', targetFileId: 'fil-1' },
    });
    expect(conflictDisc.context.discriminators).toEqual({ conflictPolicy: 'new_version' });
    expect(conflictDisc.targetIds).toEqual(['fld-1', 'fil-1']);
  });

  it('normalizes only operationId UUID casing on upload-operation routes while preserving other IDs (R4-P3-02)', () => {
    const lowerUuid = '11111111-2222-4333-8444-aaaaaaaaaaaa';
    const upperUuid = lowerUuid.toUpperCase();
    const res = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/files/upload-complete',
      url: 'http://127.0.0.1/api/files/upload-complete',
      body: {
        operationId: upperUuid,
        versionId: upperUuid,
        fileId: 'File-Case-1',
      },
    });
    expect(res.context.bodyTargetFields.operationId).toBe(lowerUuid);
    expect(res.context.bodyTargetFields.versionId).toBe(upperUuid);
    expect(res.targetIds).toEqual([lowerUuid, upperUuid, 'File-Case-1']);

    const routeParam = extractRequestTargetContext({
      params: { operationId: upperUuid },
      routeTemplate: '/api/upload-operations/:operationId',
      url: `http://127.0.0.1/api/upload-operations/${upperUuid}`,
    });
    expect(routeParam.context.params.operationId).toBe(lowerUuid);
    expect(routeParam.targetIds).toEqual([lowerUuid]);

    const otherRoute = extractRequestTargetContext({
      params: {},
      routeTemplate: '/api/files/:fileId',
      url: `http://127.0.0.1/api/files/${upperUuid}?operationId=${upperUuid}`,
    });
    expect(otherRoute.context.query.operationId).toBe(upperUuid);
    expect(otherRoute.targetIds).toEqual([upperUuid]);
  });
});
