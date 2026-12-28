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
    expect(validateTargetId(' ok-id_123 ')).toBeNull();
    expect(validateTargetId(' ok-id_123')).toBeNull();
    expect(validateTargetId('ok-id_123 ')).toBeNull();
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

  it('rejects whitespace-padded target IDs by default and trims only on verified handler routes (PR #83 Codex P2 5069565113)', () => {
    const paddedFile = extractRequestTargetContext({
      routeTemplate: '/api/files/:fileId',
      url: 'http://127.0.0.1/api/files/%20fil-1%20',
    });
    expect(paddedFile.context.params).toEqual({});
    expect(paddedFile.targetIds).toEqual([]);

    const paddedTimeline = extractRequestTargetContext({
      routeTemplate: '/api/items/:itemType/:itemId/timeline',
      url: 'http://127.0.0.1/api/items/file/%20fil-1%20/timeline',
    });
    expect(paddedTimeline.context.params.itemId).toBe('fil-1');
    expect(paddedTimeline.targetIds).toEqual(['fil-1']);

    const lowerUuid = '11111111-2222-4333-8444-aaaaaaaaaaaa';
    const upperUuid = lowerUuid.toUpperCase();
    const paddedUploadOp = extractRequestTargetContext({
      routeTemplate: '/api/upload-operations/:operationId',
      url: `http://127.0.0.1/api/upload-operations/%20${upperUuid}%20`,
    });
    expect(paddedUploadOp.context.params.operationId).toBe(lowerUuid);
    expect(paddedUploadOp.targetIds).toEqual([lowerUuid]);

    const paddedUploadInit = extractRequestTargetContext({
      routeTemplate: '/api/files/upload-init',
      url: 'http://127.0.0.1/api/files/upload-init',
      body: {
        folderId: ' fld-1 ',
        expectedBaseVersionId: ' ver-1 ',
        operationId: ` ${upperUuid} `,
      },
    });
    expect(paddedUploadInit.context.bodyTargetFields).toEqual({
      folderId: 'fld-1',
      expectedBaseVersionId: 'ver-1',
      operationId: lowerUuid,
    });
    expect(paddedUploadInit.targetIds).toEqual(['fld-1', 'ver-1', lowerUuid]);

    // P2-01: GET /v1/oltp/files/:fileId/versions/:versionId trims both params.
    const paddedVersionMeta = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/files/:fileId/versions/:versionId',
      url: 'http://127.0.0.1/v1/oltp/files/%20fil-1%20/versions/%20ver-1%20',
    });
    expect(paddedVersionMeta.context.params).toEqual({
      fileId: 'fil-1',
      versionId: 'ver-1',
    });
    expect(paddedVersionMeta.targetIds).toEqual(['fil-1', 'ver-1']);

    // P2-03: top-level array trimming applies only on allow-listed routes/fields.
    const paddedBackfill = extractRequestTargetContext({
      routeTemplate: '/api/governance/version-retentions/backfill',
      url: 'http://127.0.0.1/api/governance/version-retentions/backfill',
      body: {
        fileIds: [' f-1 ', 'f-2'],
        folderId: ' fld-b ',
        nested: { fileIds: [' f-nested '] },
      },
    });
    expect(paddedBackfill.targetIds).toEqual(['f-1', 'f-2', 'fld-b']);

    const paddedPrune = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/files/:fileId/versions/prune',
      url: 'http://127.0.0.1/v1/oltp/files/fil-9/versions/prune',
      body: { versionIds: [' v-1 ', 'v-2'] },
    });
    expect(paddedPrune.targetIds).toEqual(['fil-9', 'v-1', 'v-2']);

    const paddedBulkPurge = extractRequestTargetContext({
      routeTemplate: '/api/trash/bulk-purge',
      url: 'http://127.0.0.1/api/trash/bulk-purge',
      body: { fileIds: [' trash-1 '], operationId: ' op-purge-1 ' },
    });
    expect(paddedBulkPurge.targetIds).toEqual(['trash-1', 'op-purge-1']);

    // P2-04: additional verified scalar fields.
    const paddedPerm = extractRequestTargetContext({
      routeTemplate: '/api/permissions',
      url: 'http://127.0.0.1/api/permissions',
      body: { targetType: 'file', targetId: ' fil-p ', granteeId: ' usr-g ' },
    });
    expect(paddedPerm.context.bodyTargetFields).toEqual({
      targetId: 'fil-p',
      granteeId: 'usr-g',
    });

    const paddedTicket = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/files/:fileId/delivery-ticket',
      url: 'http://127.0.0.1/v1/oltp/files/fil-t/delivery-ticket',
      body: { versionId: ' ver-t ', shareGrantId: ' sg-1 ' },
    });
    expect(paddedTicket.targetIds).toEqual(['fil-t', 'ver-t', 'sg-1']);

    const paddedSyncBootstrap = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/sync/bootstrap',
      url: 'http://127.0.0.1/v1/oltp/sync/bootstrap?folderId=%20fld-s%20',
    });
    expect(paddedSyncBootstrap.context.query.folderId).toBe('fld-s');

    const paddedSyncUploadInit = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/sync/uploads/init',
      url: 'http://127.0.0.1/v1/oltp/sync/uploads/init',
      body: { folderId: ' fld-raw ', expectedFileId: ' fil-exp ' },
    });
    expect(paddedSyncUploadInit.context.bodyTargetFields).toEqual({
      expectedFileId: 'fil-exp',
    });
    expect(paddedSyncUploadInit.targetIds).toEqual(['fil-exp']);

    // P2-06: Draflow workflows & events (both namespaces) + exact nested plain-object path only.
    for (const wfRoute of ['/api/governance/workflows', '/v1/oltp/governance/workflows']) {
      const wf = extractRequestTargetContext({
        routeTemplate: wfRoute,
        url: `http://127.0.0.1${wfRoute}`,
        body: {
          definitionId: ' wf-a ',
          pinnedRuleId: ' rule-a ',
          approvalPolicyId: ' pol-a ',
        },
      });
      expect(wf.targetIds).toEqual(['wf-a', 'rule-a', 'pol-a']);
    }
    for (const evRoute of ['/api/governance/events', '/v1/oltp/governance/events']) {
      const ev = extractRequestTargetContext({
        routeTemplate: evRoute,
        url: `http://127.0.0.1${evRoute}`,
        body: {
          targetFileId: ' fil-1 ',
          definitionId: ' wf-a ',
          actionPayload: { targetFolderId: ' fld-1 ' },
        },
      });
      expect(ev.targetIds).toEqual(['fil-1', 'wf-a', 'fld-1']);

      const evNestedArray = extractRequestTargetContext({
        routeTemplate: evRoute,
        url: `http://127.0.0.1${evRoute}`,
        body: {
          actionPayload: [{ targetFolderId: ' fld-arr ' }],
        },
      });
      expect(evNestedArray.targetIds).toEqual([]);
    }

    // P2-07: additional scalar routes (legal-holds, audit, search, files/search raw folderId).
    const paddedLegalHold = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/governance/legal-holds',
      url: 'http://127.0.0.1/v1/oltp/governance/legal-holds',
      body: { targetId: ' fil-l ' },
    });
    expect(paddedLegalHold.targetIds).toEqual(['fil-l']);

    const paddedAuditEvents = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/audit/events',
      url: 'http://127.0.0.1/v1/oltp/audit/events?targetId=%20fil-a%20',
    });
    expect(paddedAuditEvents.context.query.targetId).toBe('fil-a');

    const paddedViewerToken = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/audit/viewer-token',
      url: 'http://127.0.0.1/v1/oltp/audit/viewer-token',
      body: { targetId: ' fil-v ' },
    });
    expect(paddedViewerToken.targetIds).toEqual(['fil-v']);

    const paddedSearch = extractRequestTargetContext({
      routeTemplate: '/api/search',
      url: 'http://127.0.0.1/api/search?folderId=%20fld-s%20&ownerId=%20usr-o%20',
    });
    expect(paddedSearch.context.query).toEqual({ folderId: 'fld-s', ownerId: 'usr-o' });

    const paddedOltpSearch = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/files/search',
      url: 'http://127.0.0.1/v1/oltp/files/search?folderId=%20fld-raw%20&subtreeAncestorId=%20fld-anc%20',
    });
    expect(paddedOltpSearch.context.query).toEqual({ subtreeAncestorId: 'fld-anc' });
    expect(paddedOltpSearch.targetIds).toEqual(['fld-anc']);

    // P2-08: API-token folderIds[] and folder AI-policy allowedRouteIds[] (+ nested negative control).
    for (const tokRoute of ['/api/api-tokens', '/v1/oltp/api-tokens']) {
      const tok = extractRequestTargetContext({
        routeTemplate: tokRoute,
        url: `http://127.0.0.1${tokRoute}`,
        body: {
          folderIds: [' fld-a ', ' fld-b '],
          nested: { folderIds: [' fld-nested '] },
        },
      });
      expect(tok.targetIds).toEqual(['fld-a', 'fld-b']);
    }
    for (const polRoute of [
      '/api/admin/folder-ai-policies/:folderId',
      '/v1/oltp/governance/folder-ai-policies/:folderId',
    ]) {
      const pol = extractRequestTargetContext({
        routeTemplate: polRoute,
        url: `http://127.0.0.1${polRoute.replace(':folderId', 'fld-p')}`,
        body: {
          allowedRouteIds: [' rt-1 ', ' rt-2 '],
          nested: { allowedRouteIds: [' rt-nested '] },
        },
      });
      expect(pol.targetIds).toEqual(['fld-p', 'rt-1', 'rt-2']);
    }

    // P2-09: MCP audit-and-verify scalars & arrays (preserving null positions).
    const mcp = extractRequestTargetContext({
      routeTemplate: '/v1/oltp/mcp/audit-and-verify',
      url: 'http://127.0.0.1/v1/oltp/mcp/audit-and-verify',
      body: {
        fileId: ' fil-m ',
        versionId: ' ver-m ',
        expectedCurrentVersionId: ' ver-cur ',
        folderId: ' fld-m ',
        deliveredVersionIds: [' dv-1 '],
        deliveredFileIds: [' df-1 '],
        deliveredFileCurrentVersionIds: [null, ' dfv-2 '],
      },
    });
    expect(mcp.targetIds).toEqual([
      'fil-m',
      'ver-m',
      'ver-cur',
      'fld-m',
      'dv-1',
      'df-1',
      'dfv-2',
    ]);

    // P2-10: duplicate query params preserve first-occurrence semantics matching Hono.
    const dupQuery = extractRequestTargetContext({
      routeTemplate: '/api/permissions',
      url: 'http://127.0.0.1/api/permissions?targetType=file&targetId=missing%20id&targetId=%20privateFile%20',
    });
    expect(dupQuery.context.query.targetId).toBeUndefined();
    expect(dupQuery.targetIds).toEqual(['privateFile']);

    const dupDisc = extractRequestTargetContext({
      routeTemplate: '/api/permissions',
      url: 'http://127.0.0.1/api/permissions?targetType=invalid&targetType=file&targetId=fil-1',
    });
    expect(dupDisc.context.discriminators.targetType).toBeUndefined();

    // Local Codex fix11 P3: nested path matching uses exact key segments (no dotted key or empty-key wrapper).
    const literalDottedKey = extractRequestTargetContext({
      routeTemplate: '/api/governance/events',
      url: 'http://127.0.0.1/api/governance/events',
      body: { 'actionPayload.targetFolderId': ' fld-1 ' },
    });
    expect(literalDottedKey.targetIds).toEqual([]);

    const emptyKeyWrapper = extractRequestTargetContext({
      routeTemplate: '/api/governance/events',
      url: 'http://127.0.0.1/api/governance/events',
      body: { '': { actionPayload: { targetFolderId: ' fld-1 ' } } },
    });
    expect(emptyKeyWrapper.targetIds).toEqual([]);
  });

  it('uses file_version_prune hidden-404 classifier on both version prune routes (PR #83 Codex P2 5069793390)', () => {
    expect(
      resolveRouteDenialOperation('POST', '/api/files/:fileId/versions/prune').hidden404Kind
    ).toBe('file_version_prune');
    expect(
      resolveRouteDenialOperation('POST', '/v1/oltp/files/:fileId/versions/prune').hidden404Kind
    ).toBe('file_version_prune');
  });
});
