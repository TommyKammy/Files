import type { Context } from 'hono';
import { matchedRoutes } from 'hono/route';
import {
  MAX_GOVERNANCE_RULE_BYTES,
  MAX_GOVERNANCE_WORKFLOW_BYTES,
} from '../domain/draflow-governance.js';
import { MAX_NOTE_DOC_BYTES } from '../domain/nobita-note.js';
import { extractRequestTargetContext } from './denial-audit.js';

export interface ObjectFieldContract {
  readonly allowedKeys: ReadonlySet<string>;
  readonly nested?: Readonly<Record<string, ObjectFieldContract>>;
  readonly arrayItems?: Readonly<Record<string, ObjectFieldContract>>;
  /**
   * Catalog-defined keys that are non-writable or hard-prohibited.
   * Passing them through here lets field-level authorization reject them AND
   * emit a persistent refusal audit log (`C-05d` / Issue #49).
   */
  readonly deferredRestrictedKeys?: ReadonlySet<string>;
}

export interface RouteRequestContract {
  readonly allowedQueryParams: ReadonlySet<string>;
  readonly bodyKind: 'none' | 'json' | 'optional-json' | 'binary' | 'multipart';
  readonly body?: ObjectFieldContract;
  readonly maxBodyBytes?: number;
  readonly payloadTooLargeCode?: string;
  readonly unknownFieldStatus?: 400 | 422;
  readonly unknownFieldCode?: string;
  readonly unknownQueryStatus?: 400 | 422;
  readonly unknownQueryCode?: string;
}

const DEFAULT_MAX_JSON_INSPECT_BYTES = 2 * 1024 * 1024;
const MAX_DISPLAYED_KEY_LEN = 64;
const MAX_DISPLAYED_KEYS = 20;

const EMPTY_SET: ReadonlySet<string> = new Set<string>();
const keys = (...names: string[]): ReadonlySet<string> => new Set(names);

import {
  API_TOKEN_CREATE_KEYS,
  DLP_RULE_RESTRICTED_KEYS,
  DLP_RULE_WRITABLE_KEYS,
  FOLDER_AI_POLICY_PUT_KEYS,
  TENANT_POLICY_RESTRICTED_KEYS,
  TENANT_POLICY_WRITABLE_KEYS,
  TIMELINE_COMMENT_CREATE_OLTP_KEYS,
  TIMELINE_COMMENT_CREATE_WEB_KEYS,
  TIMELINE_COMMENT_EDIT_KEYS,
  TIMELINE_PLAIN_BODY_KEYS,
} from './request-contract-keys.js';

export {
  API_TOKEN_CREATE_KEYS,
  DLP_RULE_RESTRICTED_KEYS,
  DLP_RULE_WRITABLE_KEYS,
  FOLDER_AI_POLICY_PUT_KEYS,
  TENANT_POLICY_RESTRICTED_KEYS,
  TENANT_POLICY_WRITABLE_KEYS,
  TIMELINE_COMMENT_CREATE_OLTP_KEYS,
  TIMELINE_COMMENT_CREATE_WEB_KEYS,
  TIMELINE_COMMENT_EDIT_KEYS,
  TIMELINE_PLAIN_BODY_KEYS,
};

// ---------------------------------------------------------------------------
// Shared Contracts
// ---------------------------------------------------------------------------

const NO_PARAMS_NO_BODY: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'none',
};

const BINARY_NO_QUERY: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'binary',
};

const API_TOKEN_CREATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys(...API_TOKEN_CREATE_KEYS, 'idempotencyKey') },
  unknownFieldStatus: 400,
  unknownFieldCode: 'UNKNOWN_FIELD',
};

const SCIM_TOKEN_CREATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys('name', 'idpIssuer', 'idempotencyKey') },
};

const FOLDER_AI_POLICY_PUT_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys(...FOLDER_AI_POLICY_PUT_KEYS, 'expectedVersion') },
  unknownFieldStatus: 400,
  unknownFieldCode: 'INVALID_REQUEST',
};

const EXPECTED_VERSION_DELETE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('expectedVersion'),
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('expectedVersion') },
};

const PERMISSION_DELETE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('expectedVersion'),
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('expectedVersion', 'idempotencyKey') },
};

const VERSION_RETENTION_BACKFILL_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('fileIds', 'folderId') },
};

const VERSION_RESTORE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('reason', 'expectedVersion', 'expectedCurrentVersionId') },
};

const VERSION_PRUNE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('versionIds', 'keepLatest', 'dryRun') },
};

const TRASH_RESTORE_PREVIEW_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys('targetType', 'targetId', 'destinationFolderId') },
};

const TRASH_RESTORE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys('targetType', 'targetId', 'conflictStrategy', 'reason') },
};

const TRASH_BULK_PURGE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys('operationId', 'dryRun', 'maxItemsPerPass', 'fileIds') },
};

const FOLDER_PURGE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('dryRun', 'maxItemsPerPass', 'operationId'),
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('operationId', 'dryRun', 'maxItemsPerPass') },
};

const NOTE_CREATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  maxBodyBytes: MAX_NOTE_DOC_BYTES + 16_384,
  payloadTooLargeCode: 'NOTE_TOO_LARGE',
  body: { allowedKeys: keys('folderId', 'name', 'classification', 'idempotencyKey', 'doc') },
};

const NOTE_UPDATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  maxBodyBytes: MAX_NOTE_DOC_BYTES + 16_384,
  payloadTooLargeCode: 'NOTE_TOO_LARGE',
  body: { allowedKeys: keys('doc', 'expectedVersion', 'idempotencyKey', 'comment') },
};

const NOTE_RESTORE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'optional-json',
  body: { allowedKeys: keys('expectedVersion', 'idempotencyKey') },
};

const GOVERNANCE_RULE_CREATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  maxBodyBytes: MAX_GOVERNANCE_RULE_BYTES + 4_096,
  body: { allowedKeys: keys('rule') },
};

const GOVERNANCE_WORKFLOW_CREATE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  maxBodyBytes: MAX_GOVERNANCE_WORKFLOW_BYTES + 8_192,
  body: {
    allowedKeys: keys(
      'definitionId',
      'revision',
      'name',
      'triggerEvent',
      'pinnedRuleId',
      'pinnedRuleRevision',
      'approvalPolicyId',
      'approvalPolicyRevision',
      'autoCommitWhenUnmatched',
      'workflow'
    ),
  },
};

const GOVERNANCE_EVENT_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: {
    allowedKeys: keys(
      'idempotencyKey',
      'triggerEvent',
      'targetFileId',
      'purpose',
      'actionPayload',
      'eventFacts',
      'definitionId',
      'definitionRevision',
      'approvalTtlSeconds'
    ),
  },
};

const GOVERNANCE_APPROVAL_DECIDE_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys('decision', 'reason', 'expectedTargetVersion') },
};

const GOVERNANCE_APPROVALS_LIST_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('status', 'limit'),
  bodyKind: 'none',
};

const FILE_VERSIONS_LIST_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('limit', 'cursor'),
  bodyKind: 'none',
};

const CONTENT_INTENT_CONTRACT: RouteRequestContract = {
  allowedQueryParams: keys('intent'),
  bodyKind: 'none',
};

const TIMELINE_COMMENT_EDIT_CONTRACT: RouteRequestContract = {
  allowedQueryParams: EMPTY_SET,
  bodyKind: 'json',
  body: { allowedKeys: keys(...TIMELINE_COMMENT_EDIT_KEYS, 'expectedVersion') },
  unknownFieldStatus: 422,
  unknownFieldCode: 'UNKNOWN_PROPERTY',
};

// ---------------------------------------------------------------------------
// Auth / Health / SCIM Exempt Routes (explicitly excluded per Issue #49)
//
// Issue #49 exempts requests handled by authentication components (login,
// callback, logout, local dev-login, and SCIM provisioning). Authenticated
// identity/ToS read endpoints (`GET /api/auth/me`, `GET /v1/oltp/auth/me`,
// `GET /api/auth/tos`) remain intentionally protected by `REQUEST_CONTRACTS`.
// ---------------------------------------------------------------------------

export const AUTH_EXEMPT_ROUTE_KEYS: ReadonlySet<string> = new Set([
  'GET /health',
  'GET /api/health',
  'GET /auth/login',
  'GET /auth/callback',
  'POST /auth/logout',
  'GET /auth/dev-accounts',
  'POST /auth/dev-login',
]);

export function isAuthExemptRoute(method: string, routePath: string): boolean {
  if (AUTH_EXEMPT_ROUTE_KEYS.has(`${method.toUpperCase()} ${routePath}`)) return true;
  if (routePath === '/scim/v2' || routePath.startsWith('/scim/v2/')) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Complete Route Contract Registry (all non-exempt /api/* and /v1/oltp/*)
// ---------------------------------------------------------------------------

export const REQUEST_CONTRACTS: ReadonlyMap<string, RouteRequestContract> = new Map<
  string,
  RouteRequestContract
>([
  // --- Internal service-to-service ---
  [
    'POST /v1/oltp/internal/delivery/reauthorize',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(
          'ticketJti',
          'tenantId',
          'actorId',
          'fileId',
          'fileVersion',
          'authzEpoch',
          'intent',
          'shareGrantId',
          'apiTokenId',
          'pinnedVersionId',
          'correlationId'
        ),
      },
    },
  ],

  // --- /v1/oltp/* ---
  ['GET /v1/oltp/auth/me', NO_PARAMS_NO_BODY],
  [
    'POST /v1/oltp/mcp/audit-and-verify',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(
          'toolName',
          'expectedAccessEpoch',
          'syntheticOnly',
          'fileId',
          'versionId',
          'deliveredVersionIds',
          'expectedCurrentVersionId',
          'folderId',
          'includeSubfolders',
          'deliveredFileIds',
          'deliveredFileCurrentVersionIds',
          'resultCount'
        ),
      },
      unknownFieldStatus: 400,
      unknownFieldCode: 'INVALID_REQUEST',
    },
  ],
  ['GET /v1/oltp/api-tokens', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/api-tokens/:tokenId', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/api-tokens', API_TOKEN_CREATE_CONTRACT],
  ['POST /v1/oltp/api-tokens/:tokenId/rotate', NO_PARAMS_NO_BODY],
  ['DELETE /v1/oltp/api-tokens/:tokenId', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/files/:fileId/versions', FILE_VERSIONS_LIST_CONTRACT],
  ['GET /v1/oltp/files/:fileId/versions/:versionId', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/retention-guarantees', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/governance/version-retentions/backfill', VERSION_RETENTION_BACKFILL_CONTRACT],
  ['GET /v1/oltp/files/:fileId/versions/:versionId/restore-preview', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/files/:fileId/versions/:versionId/restore', VERSION_RESTORE_CONTRACT],
  ['POST /v1/oltp/files/:fileId/versions/prune', VERSION_PRUNE_CONTRACT],
  ['POST /v1/oltp/trash/restore-preview', TRASH_RESTORE_PREVIEW_CONTRACT],
  ['POST /v1/oltp/trash/restore', TRASH_RESTORE_CONTRACT],
  ['POST /v1/oltp/trash/bulk-purge', TRASH_BULK_PURGE_CONTRACT],
  ['GET /v1/oltp/trash/purge-jobs/:jobId', NO_PARAMS_NO_BODY],
  ['DELETE /v1/oltp/folders/:folderId/purge', FOLDER_PURGE_CONTRACT],
  [
    'POST /v1/oltp/governance/trash-purge/run',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'optional-json',
      body: { allowedKeys: keys('maxItems') },
    },
  ],
  ['GET /v1/oltp/upload-operations/:operationId', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/admin/scim-tokens', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/admin/scim-tokens', SCIM_TOKEN_CREATE_CONTRACT],
  ['POST /v1/oltp/admin/scim-tokens/:tokenId/rotate', NO_PARAMS_NO_BODY],
  ['DELETE /v1/oltp/admin/scim-tokens/:tokenId', NO_PARAMS_NO_BODY],
  [
    'POST /v1/oltp/authz/check',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('targetType', 'targetId', 'capability') },
    },
  ],
  [
    'GET /v1/oltp/folders',
    {
      allowedQueryParams: keys('parentId', 'cursor', 'limit'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/folders',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'parentId', 'classification', 'idempotencyKey') },
    },
  ],
  [
    'POST /v1/oltp/folders/:id/move',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('targetParentId', 'expectedVersion', 'idempotencyKey') },
    },
  ],
  [
    'GET /v1/oltp/files/search',
    {
      allowedQueryParams: keys(
        'folderId',
        'subtreeAncestorId',
        'classification',
        'updatedFrom',
        'updatedTo',
        'sortBy',
        'sortDir',
        'includeTotalCount',
        'cursor',
        'limit',
        'q'
      ),
      bodyKind: 'none',
    },
  ],
  [
    'GET /v1/oltp/timeline',
    {
      allowedQueryParams: keys('itemType', 'itemId', 'cursor', 'limit', 'eventType'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/timeline/comments',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: TIMELINE_COMMENT_CREATE_OLTP_KEYS,
        nested: {
          body: { allowedKeys: TIMELINE_PLAIN_BODY_KEYS },
        },
      },
      unknownFieldStatus: 422,
      unknownFieldCode: 'UNKNOWN_PROPERTY',
    },
  ],
  [
    'GET /v1/oltp/timeline/submissions/:submissionId',
    {
      allowedQueryParams: keys('itemType', 'itemId'),
      bodyKind: 'none',
    },
  ],
  ['PATCH /v1/oltp/timeline/comments/:entryId', TIMELINE_COMMENT_EDIT_CONTRACT],
  ['DELETE /v1/oltp/timeline/comments/:entryId', EXPECTED_VERSION_DELETE_CONTRACT],
  ['GET /v1/oltp/governance/tenant-policy', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/tenant-policy/external-share-expiry', NO_PARAMS_NO_BODY],
  [
    'POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('mode', 'maxDays', 'limit', 'cursor'),
      },
    },
  ],
  [
    'PATCH /v1/oltp/governance/tenant-policy/external-share-expiry',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('mode', 'maxDays', 'reason', 'backfillExpiresAt', 'expectedVersion', 'expectedImpactDigest'),
      },
    },
  ],
  ['POST /v1/oltp/governance/share-grants/:grantId/revoke', NO_PARAMS_NO_BODY],
  [
    'PATCH /v1/oltp/governance/tenant-policy',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(...TENANT_POLICY_WRITABLE_KEYS, 'expectedVersion'),
        deferredRestrictedKeys: TENANT_POLICY_RESTRICTED_KEYS,
      },
    },
  ],
  ['GET /v1/oltp/governance/dlp-rules/:ruleId', NO_PARAMS_NO_BODY],
  [
    'PATCH /v1/oltp/governance/dlp-rules/:ruleId',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(...DLP_RULE_WRITABLE_KEYS, 'expectedVersion'),
        deferredRestrictedKeys: DLP_RULE_RESTRICTED_KEYS,
      },
    },
  ],
  ['GET /v1/oltp/files/:fileId/governance', NO_PARAMS_NO_BODY],
  ['DELETE /v1/oltp/files/:fileId/purge', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/storage/stats', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/storage/stats/reconcile', NO_PARAMS_NO_BODY],
  [
    'GET /v1/oltp/storage/duplicates',
    {
      allowedQueryParams: keys('limit'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/storage/gc/run',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'optional-json',
      body: { allowedKeys: keys('limit', 'ignoreGracePeriod') },
    },
  ],
  [
    'GET /v1/oltp/governance/legal-holds',
    {
      allowedQueryParams: keys('status'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/governance/legal-holds',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'reason', 'targetType', 'targetId', 'idempotencyKey') },
    },
  ],
  ['POST /v1/oltp/governance/legal-holds/:holdId/release', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/retention-policies', NO_PARAMS_NO_BODY],
  [
    'POST /v1/oltp/governance/retention-policies',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('name', 'targetType', 'targetValue', 'retentionDays', 'enabled', 'idempotencyKey'),
      },
    },
  ],
  [
    'PATCH /v1/oltp/governance/retention-policies/:policyId',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'retentionDays', 'enabled', 'expectedVersion') },
    },
  ],
  ['DELETE /v1/oltp/governance/retention-policies/:policyId', EXPECTED_VERSION_DELETE_CONTRACT],
  [
    'GET /v1/oltp/audit/events',
    {
      allowedQueryParams: keys(
        'cursor',
        'limit',
        'classification',
        'action',
        'targetType',
        'targetId'
      ),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/audit/viewer-token',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('targetType', 'targetId', 'ttlSeconds') },
    },
  ],
  ['GET /v1/oltp/ops/health', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/notes', NOTE_CREATE_CONTRACT],
  ['GET /v1/oltp/notes/:fileId', NO_PARAMS_NO_BODY],
  ['PUT /v1/oltp/notes/:fileId', NOTE_UPDATE_CONTRACT],
  ['GET /v1/oltp/notes/:fileId/versions', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/notes/:fileId/versions/:versionNum/restore', NOTE_RESTORE_CONTRACT],
  ['DELETE /v1/oltp/notes/:fileId', EXPECTED_VERSION_DELETE_CONTRACT],
  ['POST /v1/oltp/notes/:fileId/attachments', BINARY_NO_QUERY],
  ['GET /v1/oltp/notes/:fileId/attachments/:attachmentId', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/governance/rules', GOVERNANCE_RULE_CREATE_CONTRACT],
  ['POST /v1/oltp/governance/workflows', GOVERNANCE_WORKFLOW_CREATE_CONTRACT],
  ['POST /v1/oltp/governance/events', GOVERNANCE_EVENT_CONTRACT],
  ['GET /v1/oltp/governance/operations/:operationId', NO_PARAMS_NO_BODY],
  ['POST /v1/oltp/governance/operations/:operationId/cancel', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/approvals', GOVERNANCE_APPROVALS_LIST_CONTRACT],
  ['POST /v1/oltp/governance/approvals/:requestId/decide', GOVERNANCE_APPROVAL_DECIDE_CONTRACT],
  [
    'POST /v1/oltp/files/:fileId/delivery-ticket',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('intent', 'shareGrantId', 'versionId', 'ttlSeconds') },
    },
  ],
  [
    'GET /v1/oltp/sync/bootstrap',
    {
      allowedQueryParams: keys('folderId', 'afterId', 'limit'),
      bodyKind: 'none',
    },
  ],
  [
    'GET /v1/oltp/sync/delta',
    {
      allowedQueryParams: keys(
        'folderId',
        'sinceSeq',
        'limit',
        'authzEpoch',
        'tenantId',
        'principalId'
      ),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/sync/uploads/init',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(
          'folderId',
          'relativePath',
          'expectedSha256',
          'totalSizeBytes',
          'chunkSizeBytes',
          'chunkCount',
          'expectedFileId',
          'expectedVersion',
          'classification',
          'mimeType'
        ),
      },
    },
  ],
  ['PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex', BINARY_NO_QUERY],
  ['POST /v1/oltp/sync/uploads/:sessionId/commit', NO_PARAMS_NO_BODY],
  [
    'GET /v1/oltp/sync/files/:fileId/chunks',
    {
      allowedQueryParams: keys('offset', 'length', 'expectedVersion', 'version'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /v1/oltp/files/:fileId/ai-classify',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('operationId', 'excerpt', 'preferredRouteId') },
    },
  ],
  [
    'POST /v1/oltp/ai/suggestions/:suggestionId/decide',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('decision', 'expectedVersion') },
    },
  ],
  [
    'PATCH /v1/oltp/files/:fileId/classification',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('classification', 'expectedVersion') },
    },
  ],
  ['GET /v1/oltp/files/:fileId/classification-status', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/folder-ai-policies', NO_PARAMS_NO_BODY],
  ['GET /v1/oltp/governance/folder-ai-policies/:folderId', NO_PARAMS_NO_BODY],
  ['PUT /v1/oltp/governance/folder-ai-policies/:folderId', FOLDER_AI_POLICY_PUT_CONTRACT],
  ['DELETE /v1/oltp/governance/folder-ai-policies/:folderId', EXPECTED_VERSION_DELETE_CONTRACT],
  [
    'POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs',
    NO_PARAMS_NO_BODY,
  ],
  ['GET /v1/oltp/audit/backlog', NO_PARAMS_NO_BODY],

  // --- /api/* (Web BFF) ---
  ['GET /api/auth/me', NO_PARAMS_NO_BODY],
  ['GET /api/auth/tos', NO_PARAMS_NO_BODY],
  ['GET /api/sync/bootstrap', NO_PARAMS_NO_BODY],
  [
    'GET /api/sync/delta',
    {
      allowedQueryParams: keys('sinceSeq', 'limit', 'authzEpoch'),
      bodyKind: 'none',
    },
  ],
  ['POST /api/sync/ws-ticket', NO_PARAMS_NO_BODY],
  [
    'GET /api/folders/roots',
    {
      allowedQueryParams: keys('sortBy', 'sortDir', 'cursor'),
      bodyKind: 'none',
    },
  ],
  [
    'GET /api/folders/trash',
    {
      allowedQueryParams: keys(
        'limit',
        'cursor',
        'query',
        'type',
        'deletedBy',
        'deletedFrom',
        'deletedTo',
        'sort'
      ),
      bodyKind: 'none',
    },
  ],
  [
    'GET /api/shared-items',
    {
      allowedQueryParams: keys('limit'),
      bodyKind: 'none',
    },
  ],
  ['GET /api/folders/:folderId/breadcrumbs', NO_PARAMS_NO_BODY],
  [
    'GET /api/folders/:folderId/children',
    {
      allowedQueryParams: keys('include', 'limit', 'sortBy', 'sortDir', 'cursor'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /api/folders',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'parentId', 'classification') },
    },
  ],
  [
    'PATCH /api/folders/:folderId',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'classification', 'isPinned', 'expectedVersion') },
    },
  ],
  [
    'POST /api/folders/:folderId/move',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('targetParentId', 'expectedVersion') },
    },
  ],
  [
    'DELETE /api/folders/:folderId',
    {
      allowedQueryParams: keys('expectedVersion'),
      bodyKind: 'optional-json',
      body: { allowedKeys: keys('expectedVersion') },
    },
  ],
  [
    'POST /api/files/upload-init',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(
          'folderId',
          'fileName',
          'mimeType',
          'sizeBytes',
          'conflictPolicy',
          'comment',
          'operationId',
          'expectedSha256',
          'expectedBaseVersionId',
          'targetFileId',
          'classification'
        ),
      },
    },
  ],
  ['PUT /api/files/upload-put/:sessionId', BINARY_NO_QUERY],
  [
    'POST /api/files/upload-complete',
    {
      allowedQueryParams: keys('intent'),
      bodyKind: 'json',
      body: { allowedKeys: keys('fileId', 'versionId', 'operationId') },
    },
  ],
  ['GET /api/files/:fileId/content-url', CONTENT_INTENT_CONTRACT],
  ['GET /api/files/:fileId/content', CONTENT_INTENT_CONTRACT],
  ['GET /api/files/:fileId/versions/:versionId/content-url', CONTENT_INTENT_CONTRACT],
  ['GET /api/files/:fileId/versions/:versionId/content', CONTENT_INTENT_CONTRACT],
  ['GET /api/files/:fileId', NO_PARAMS_NO_BODY],
  [
    'PATCH /api/files/:fileId',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: { allowedKeys: keys('name', 'expectedVersion') },
    },
  ],
  [
    'DELETE /api/files/:fileId',
    {
      allowedQueryParams: keys('expectedVersion'),
      bodyKind: 'optional-json',
      body: { allowedKeys: keys('expectedVersion') },
    },
  ],
  [
    'GET /api/search',
    {
      allowedQueryParams: keys(
        'q',
        'type',
        'classification',
        'folderId',
        'extension',
        'ownerId',
        'tag',
        'updatedFrom',
        'updatedTo',
        'minSize',
        'maxSize',
        'limit',
        'offset'
      ),
      bodyKind: 'none',
    },
  ],
  [
    'GET /api/items/:itemType/:itemId/timeline',
    {
      allowedQueryParams: keys('cursor', 'limit', 'eventType'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /api/items/:itemType/:itemId/timeline/comments',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: TIMELINE_COMMENT_CREATE_WEB_KEYS,
        nested: {
          body: { allowedKeys: TIMELINE_PLAIN_BODY_KEYS },
        },
      },
      unknownFieldStatus: 422,
      unknownFieldCode: 'UNKNOWN_PROPERTY',
    },
  ],
  ['GET /api/items/:itemType/:itemId/timeline/submissions/:submissionId', NO_PARAMS_NO_BODY],
  ['PATCH /api/comments/:commentId', TIMELINE_COMMENT_EDIT_CONTRACT],
  ['DELETE /api/comments/:commentId', EXPECTED_VERSION_DELETE_CONTRACT],
  [
    'GET /api/permissions',
    {
      allowedQueryParams: keys('targetType', 'targetId'),
      bodyKind: 'none',
    },
  ],
  [
    'POST /api/permissions',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys(
          'targetType',
          'targetId',
          'granteeType',
          'granteeId',
          'role',
          'expiresAt',
          'expectedVersion',
          'expectedPermissionId',
          'idempotencyKey'
        ),
      },
    },
  ],
  [
    'PATCH /api/permissions/:permissionId',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('role', 'expiresAt', 'expectedVersion', 'idempotencyKey'),
      },
    },
  ],
  ['DELETE /api/permissions/:permissionId', PERMISSION_DELETE_CONTRACT],
  ['GET /api/admin/external-share-expiry', NO_PARAMS_NO_BODY],
  [
    'POST /api/admin/external-share-expiry/preview',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('mode', 'maxDays', 'limit', 'cursor'),
      },
    },
  ],
  [
    'PATCH /api/admin/external-share-expiry',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'json',
      body: {
        allowedKeys: keys('mode', 'maxDays', 'reason', 'backfillExpiresAt', 'expectedVersion', 'expectedImpactDigest'),
      },
    },
  ],
  [
    'GET /api/admin/external-share-grants',
    {
      allowedQueryParams: keys('limit', 'cursor'),
      bodyKind: 'none',
    },
  ],
  ['POST /api/share-grants/:grantId/revoke', NO_PARAMS_NO_BODY],
  [
    'GET /api/principals/search',
    {
      allowedQueryParams: keys('q', 'kind'),
      bodyKind: 'none',
    },
  ],
  ['POST /api/notes', NOTE_CREATE_CONTRACT],
  ['GET /api/notes/:fileId', NO_PARAMS_NO_BODY],
  ['PUT /api/notes/:fileId', NOTE_UPDATE_CONTRACT],
  ['GET /api/notes/:fileId/versions', NO_PARAMS_NO_BODY],
  ['POST /api/notes/:fileId/versions/:versionNum/restore', NOTE_RESTORE_CONTRACT],
  ['DELETE /api/notes/:fileId', EXPECTED_VERSION_DELETE_CONTRACT],
  ['POST /api/notes/:fileId/attachments', BINARY_NO_QUERY],
  ['GET /api/notes/:fileId/attachments/:attachmentId', NO_PARAMS_NO_BODY],
  [
    'GET /api/governance/rules',
    {
      allowedQueryParams: keys('limit'),
      bodyKind: 'none',
    },
  ],
  ['POST /api/governance/rules', GOVERNANCE_RULE_CREATE_CONTRACT],
  [
    'GET /api/governance/workflows',
    {
      allowedQueryParams: keys('limit'),
      bodyKind: 'none',
    },
  ],
  ['POST /api/governance/workflows', GOVERNANCE_WORKFLOW_CREATE_CONTRACT],
  ['POST /api/governance/events', GOVERNANCE_EVENT_CONTRACT],
  ['GET /api/governance/operations/:operationId', NO_PARAMS_NO_BODY],
  ['POST /api/governance/operations/:operationId/cancel', NO_PARAMS_NO_BODY],
  ['GET /api/governance/approvals', GOVERNANCE_APPROVALS_LIST_CONTRACT],
  ['POST /api/governance/approvals/:requestId/decide', GOVERNANCE_APPROVAL_DECIDE_CONTRACT],
  ['GET /api/favorites', NO_PARAMS_NO_BODY],
  ['GET /api/collections', NO_PARAMS_NO_BODY],
  [
    'POST /api/recents/touch',
    {
      allowedQueryParams: EMPTY_SET,
      bodyKind: 'optional-json',
      body: { allowedKeys: keys('itemType', 'itemId', 'action') },
    },
  ],
  [
    'GET /api/notifications',
    {
      allowedQueryParams: keys('limit', 'unreadOnly'),
      bodyKind: 'none',
    },
  ],
  ['GET /api/notifications/unread-count', NO_PARAMS_NO_BODY],
  ['GET /api/admin/scim-tokens', NO_PARAMS_NO_BODY],
  ['POST /api/admin/scim-tokens', SCIM_TOKEN_CREATE_CONTRACT],
  ['POST /api/admin/scim-tokens/:tokenId/rotate', NO_PARAMS_NO_BODY],
  ['POST /api/admin/scim-tokens/:tokenId/revoke', NO_PARAMS_NO_BODY],
  ['GET /api/api-tokens', NO_PARAMS_NO_BODY],
  ['GET /api/api-tokens/:tokenId', NO_PARAMS_NO_BODY],
  ['POST /api/api-tokens', API_TOKEN_CREATE_CONTRACT],
  ['POST /api/api-tokens/:tokenId/rotate', NO_PARAMS_NO_BODY],
  ['DELETE /api/api-tokens/:tokenId', NO_PARAMS_NO_BODY],
  ['GET /api/upload-operations/:operationId', NO_PARAMS_NO_BODY],
  ['GET /api/files/:fileId/versions', FILE_VERSIONS_LIST_CONTRACT],
  ['GET /api/governance/retention-guarantees', NO_PARAMS_NO_BODY],
  ['POST /api/governance/version-retentions/backfill', VERSION_RETENTION_BACKFILL_CONTRACT],
  ['GET /api/files/:fileId/versions/:versionId/restore-preview', NO_PARAMS_NO_BODY],
  ['POST /api/files/:fileId/versions/:versionId/restore', VERSION_RESTORE_CONTRACT],
  ['POST /api/files/:fileId/versions/prune', VERSION_PRUNE_CONTRACT],
  ['POST /api/trash/restore-preview', TRASH_RESTORE_PREVIEW_CONTRACT],
  ['POST /api/trash/restore', TRASH_RESTORE_CONTRACT],
  ['POST /api/trash/bulk-purge', TRASH_BULK_PURGE_CONTRACT],
  ['GET /api/trash/purge-jobs/:jobId', NO_PARAMS_NO_BODY],
  ['DELETE /api/folders/:folderId/purge', FOLDER_PURGE_CONTRACT],
  ['GET /api/files/:fileId/classification-status', NO_PARAMS_NO_BODY],
  ['GET /api/admin/folder-ai-policies', NO_PARAMS_NO_BODY],
  ['GET /api/admin/folder-ai-policies/:folderId', NO_PARAMS_NO_BODY],
  ['PUT /api/admin/folder-ai-policies/:folderId', FOLDER_AI_POLICY_PUT_CONTRACT],
  ['DELETE /api/admin/folder-ai-policies/:folderId', EXPECTED_VERSION_DELETE_CONTRACT],
  [
    'POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs',
    NO_PARAMS_NO_BODY,
  ],
]);

// ---------------------------------------------------------------------------
// Validation Helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeKeyForDisplay(raw: string): string {
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, '');
  return cleaned.length > MAX_DISPLAYED_KEY_LEN
    ? `${cleaned.slice(0, MAX_DISPLAYED_KEY_LEN)}...`
    : cleaned;
}

export function findUnknownQueryParams(
  url: string,
  allowedQueryParams: ReadonlySet<string>
): string[] {
  const parsed = new URL(url);
  const unknown: string[] = [];
  const seen = new Set<string>();
  for (const key of parsed.searchParams.keys()) {
    if (!allowedQueryParams.has(key) && !seen.has(key)) {
      seen.add(key);
      unknown.push(sanitizeKeyForDisplay(key));
      if (unknown.length >= MAX_DISPLAYED_KEYS) break;
    }
  }
  return unknown;
}

export function findUnknownObjectFields(
  value: Record<string, unknown>,
  contract: ObjectFieldContract | undefined,
  prefix = '',
  out: string[] = []
): string[] {
  for (const key of Object.keys(value)) {
    if (out.length >= MAX_DISPLAYED_KEYS) return out;
    const path = prefix ? `${prefix}.${key}` : key;
    if (!contract) {
      out.push(sanitizeKeyForDisplay(path));
      continue;
    }
    const isDeferred = prefix === '' && Boolean(contract.deferredRestrictedKeys?.has(key));
    if (!contract.allowedKeys.has(key) && !isDeferred) {
      out.push(sanitizeKeyForDisplay(path));
      continue;
    }
    if (isDeferred) continue;
    const nestedContract = contract.nested?.[key];
    if (nestedContract && isPlainObject(value[key])) {
      findUnknownObjectFields(value[key], nestedContract, path, out);
    }
    const arrayItemContract = contract.arrayItems?.[key];
    if (arrayItemContract && Array.isArray(value[key])) {
      for (let i = 0; i < value[key].length; i += 1) {
        if (out.length >= MAX_DISPLAYED_KEYS) return out;
        const item = value[key][i];
        if (isPlainObject(item)) {
          findUnknownObjectFields(item, arrayItemContract, `${path}[${i}]`, out);
        }
      }
    }
  }
  return out;
}

type BoundedBodyReadResult =
  | { readonly kind: 'ok'; readonly text: string }
  | { readonly kind: 'too_large' }
  | { readonly kind: 'read_error' };

async function readBoundedText(rawReq: Request, maxBytes: number): Promise<BoundedBodyReadResult> {
  // Check Content-Length BEFORE rawReq.clone() so oversized requests never tee the stream.
  const clHeader = rawReq.headers.get('content-length');
  if (clHeader !== null) {
    const parsedLen = Number.parseInt(clHeader, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { kind: 'too_large' };
    }
  }
  let cloned: Request;
  try {
    cloned = rawReq.clone();
  } catch {
    return { kind: 'read_error' };
  }
  const body = cloned.body;
  if (!body) return { kind: 'ok', text: '' };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        // Non-blocking cancel avoids WHATWG ReadableStreamDefaultTee deadlock when branch 2
        // (c.req.raw.body) has not yet been consumed or canceled by the downstream route handler.
        void reader.cancel().catch(() => undefined);
        return { kind: 'too_large' };
      }
      chunks.push(value);
    }
  } catch {
    void reader.cancel().catch(() => undefined);
    return { kind: 'read_error' };
  } finally {
    reader.releaseLock();
  }
  if (total === 0) return { kind: 'ok', text: '' };
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    buf.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { kind: 'ok', text: Buffer.from(buf).toString('utf8') };
}

export function resolveMatchedRoutePath(c: Context): string | null {
  try {
    const method = c.req.method.toUpperCase();
    const matches = matchedRoutes(c);
    for (let i = matches.length - 1; i >= 0; i -= 1) {
      const route = matches[i];
      if (!route) continue;
      if (route.method === method && !route.path.endsWith('/*')) {
        return route.path;
      }
    }
  } catch {
    return null;
  }
  return null;
}

function resolveMatchedRouteKey(c: Context): string | null {
  const path = resolveMatchedRoutePath(c);
  return path ? `${c.req.method.toUpperCase()} ${path}` : null;
}

const METHODS_WITHOUT_BODY = new Set(['GET', 'HEAD']);

/**
 * Safely reads and parses a bounded JSON object body for pre-contract refusal
 * audit target-ID extraction (`C-06c` / Issue #45). Reuses `readBoundedText`
 * so `Content-Length` is checked before cloning and tee-stream cancellation is non-blocking.
 */
export async function readBoundedJsonForDenialAudit(
  rawReq: Request,
  maxBytes = DEFAULT_MAX_JSON_INSPECT_BYTES
): Promise<unknown> {
  const method = rawReq.method.toUpperCase();
  if (METHODS_WITHOUT_BODY.has(method)) return undefined;
  const ct = (rawReq.headers.get('content-type') ?? '').toLowerCase();
  if (!ct.includes('application/json')) return undefined;
  const readRes = await readBoundedText(rawReq, maxBytes);
  if (readRes.kind !== 'ok') return undefined;
  const trimmed = readRes.text.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Validates query parameters and JSON body fields against the centralized
 * `REQUEST_CONTRACTS` registry. Returns a ready-to-send error `Response` on
 * unknown fields/params (NEVER echoing submitted values), or `null` when valid.
 */
export async function validateRequestAgainstContract(c: Context): Promise<Response | null> {
  const matchedPath = resolveMatchedRoutePath(c);
  if (matchedPath) {
    c.set('matchedRouteTemplate', matchedPath);
  }
  const routeKey = matchedPath ? `${c.req.method.toUpperCase()} ${matchedPath}` : null;
  if (!routeKey) return null;
  const contract = REQUEST_CONTRACTS.get(routeKey);
  if (!contract) return null;

  const storeTargetContext = (body?: unknown) => {
    try {
      const extracted = extractRequestTargetContext({
        params: c.req.param(),
        url: c.req.url,
        routeTemplate: matchedPath ?? undefined,
        body,
      });
      c.set('requestTargetIds', extracted.targetIds);
      c.set('requestTargetContext', extracted.context);
    } catch {
      // Never break request handling during audit metadata extraction.
    }
  };
  storeTargetContext();

  const unknownQueryParams = findUnknownQueryParams(c.req.url, contract.allowedQueryParams);
  if (unknownQueryParams.length > 0) {
    return c.json(
      {
        error: `Unknown query parameter(s): ${unknownQueryParams.join(', ')}`,
        code: contract.unknownQueryCode ?? 'UNKNOWN_QUERY_PARAM',
        unknownParams: unknownQueryParams,
      },
      contract.unknownQueryStatus ?? 422
    );
  }

  const method = c.req.method.toUpperCase();
  if (METHODS_WITHOUT_BODY.has(method)) return null;
  if (contract.bodyKind === 'binary' || contract.bodyKind === 'multipart') return null;

  const maxBytes = contract.maxBodyBytes ?? DEFAULT_MAX_JSON_INSPECT_BYTES;
  const readRes = await readBoundedText(c.req.raw, maxBytes);
  if (readRes.kind === 'too_large') {
    return c.json(
      {
        error: 'Request body exceeds maximum allowed size',
        code: contract.payloadTooLargeCode ?? 'PAYLOAD_TOO_LARGE',
      },
      413
    );
  }
  if (readRes.kind === 'read_error') {
    return c.json({ error: 'Unable to read request body', code: 'INVALID_REQUEST' }, 400);
  }
  const trimmed = readRes.text.trim();
  if (trimmed.length === 0) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null; // Malformed JSON -> let route handler emit 400 INVALID_REQUEST
  }

  storeTargetContext(parsed);

  if (!isPlainObject(parsed)) return null;

  const unknownFields = findUnknownObjectFields(parsed, contract.body);
  if (unknownFields.length > 0) {
    return c.json(
      {
        error: `Unknown field(s): ${unknownFields.join(', ')}`,
        code: contract.unknownFieldCode ?? 'UNKNOWN_FIELD',
        unknownFields,
      },
      contract.unknownFieldStatus ?? 422
    );
  }

  return null;
}
