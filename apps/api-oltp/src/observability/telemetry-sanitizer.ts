const MAX_ATTR_STRING_LENGTH = 128;

const SENSITIVE_KEY_PATTERN =
  /(?:authorization|cookie|token|secret|password|passwd|apikey|api_key|hmac|credential|email|sql|query_text|db\.statement|body|content|payload|pattern|dlp|ssn|credit_card|my_number|phone|address|actor_email|actor_ip|webhook_secret|signed_?url|object_?key|presigned)/i;

const SENSITIVE_VALUE_PATTERNS: readonly RegExp[] = [
  /(?:^|\s)(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/i,
  /(?:^|[\s;,&])token\s*=\s*[^\s;,&]{4,}/i,
  /X-Amz-Signature=[^&\s]+/i,
  /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/,
  /\bfls_[A-Za-z0-9_-]{16,}\b/,
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/,
  /\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b/i,
  /(?<!\d)(?:\d[ -]?){12,}(?!\d)/,
];

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;
const SAFE_SHORT_CODE_RE = /^[A-Za-z0-9_./:-]{1,64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ALLOWED_HTTP_METHODS = new Set(['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']);
const ALLOWED_STATUS_CLASSES = new Set(['1xx', '2xx', '3xx', '4xx', '5xx', 'other']);
const ALLOWED_OUTBOX_SINKS = new Set(['retraced', 'timeline', 'webhook', 'other']);
const ALLOWED_OUTBOX_OUTCOMES = new Set([
  'delivered',
  'duplicate',
  'retry',
  'dead_letter',
  'released',
  'rejected',
  'claim_lost',
  'error',
  'other',
]);
const ALLOWED_AUTHZ_OUTCOMES = new Set(['allow', 'deny', 'stale', 'error', 'other']);

const KNOWN_ROUTE_TEMPLATES = new Set([
  '/health',
  '/api/health',
  '/auth/login',
  '/auth/callback',
  '/auth/logout',
  '/auth/dev-accounts',
  '/auth/dev-login',
  '/api/auth/me',
  '/api/auth/tos',
  '/api/sync/bootstrap',
  '/api/sync/delta',
  '/api/sync/ws-ticket',
  '/api/folders',
  '/api/folders/roots',
  '/api/folders/trash',
  '/api/folders/:folderId',
  '/api/folders/:folderId/children',
  '/api/folders/:folderId/breadcrumbs',
  '/api/folders/:folderId/move',
  '/api/files/upload-init',
  '/api/files/upload-put/:sessionId',
  '/api/files/upload-complete',
  '/api/files/:fileId',
  '/api/files/:fileId/versions',
  '/api/files/:fileId/versions/prune',
  '/api/files/:fileId/versions/:versionId/restore-preview',
  '/api/files/:fileId/versions/:versionId/restore',
  '/api/files/:fileId/versions/:versionId/content-url',
  '/api/files/:fileId/versions/:versionId/content',
  '/api/trash/restore-preview',
  '/api/trash/restore',
  '/api/trash/bulk-purge',
  '/api/trash/purge-jobs/:jobId',
  '/api/folders/:folderId/purge',
  '/api/governance/retention-guarantees',
  '/api/governance/version-retentions/backfill',
  '/api/upload-operations/:operationId',
  '/api/files/:fileId/content-url',
  '/api/files/:fileId/content',
  '/api/files/:fileId/classification-status',
  '/api/admin/folder-ai-policies',
  '/api/admin/folder-ai-policies/:folderId',
  '/api/admin/folder-ai-policies/:folderId/cancel-queued-jobs',
  '/api/items/:itemType/:itemId/timeline',
  '/api/items/:itemType/:itemId/timeline/comments',
  '/api/items/:itemType/:itemId/timeline/submissions/:submissionId',
  '/api/comments/:commentId',
  '/api/notes',
  '/api/notes/:fileId',
  '/api/notes/:fileId/versions',
  '/api/notes/:fileId/versions/:versionNum/restore',
  '/api/notes/:fileId/attachments',
  '/api/notes/:fileId/attachments/:attachmentId',
  '/api/governance/rules',
  '/api/governance/workflows',
  '/api/governance/events',
  '/api/governance/operations/:operationId',
  '/api/governance/operations/:operationId/cancel',
  '/api/governance/approvals',
  '/api/governance/approvals/:requestId/decide',
  '/api/permissions',
  '/api/permissions/:permissionId',
  '/api/principals/search',
  '/api/search',
  '/api/shared-items',
  '/api/favorites',
  '/api/collections',
  '/api/recents/touch',
  '/api/notifications',
  '/api/notifications/unread-count',
  '/api/admin/scim-tokens',
  '/api/admin/scim-tokens/:tokenId/rotate',
  '/api/admin/scim-tokens/:tokenId/revoke',
  '/api/admin/external-share-expiry',
  '/api/admin/external-share-expiry/preview',
  '/api/admin/external-share-grants',
  '/api/share-grants/:grantId/revoke',
  '/api/api-tokens',
  '/api/api-tokens/:tokenId',
  '/api/api-tokens/:tokenId/rotate',
  '/v1/oltp/auth/me',
  '/v1/oltp/api-tokens',
  '/v1/oltp/api-tokens/:tokenId',
  '/v1/oltp/api-tokens/:tokenId/rotate',
  '/v1/oltp/admin/scim-tokens',
  '/v1/oltp/admin/scim-tokens/:tokenId',
  '/v1/oltp/admin/scim-tokens/:tokenId/rotate',
  '/scim/v2/ServiceProviderConfig',
  '/scim/v2/Users',
  '/scim/v2/Users/:id',
  '/scim/v2/Groups',
  '/scim/v2/Groups/:id',
  '/v1/oltp/authz/check',
  '/v1/oltp/folders',
  '/v1/oltp/folders/:folderId/move',
  '/v1/oltp/files',
  '/v1/oltp/files/search',
  '/v1/oltp/files/:fileId/governance',
  '/v1/oltp/files/:fileId/versions',
  '/v1/oltp/files/:fileId/versions/:versionId',
  '/v1/oltp/files/:fileId/versions/prune',
  '/v1/oltp/mcp/audit-and-verify',
  '/v1/oltp/files/:fileId/versions/:versionId/restore-preview',
  '/v1/oltp/files/:fileId/versions/:versionId/restore',
  '/v1/oltp/upload-operations/:operationId',
  '/v1/oltp/files/:fileId/purge',
  '/v1/oltp/folders/:folderId/purge',
  '/v1/oltp/trash/restore-preview',
  '/v1/oltp/trash/restore',
  '/v1/oltp/trash/bulk-purge',
  '/v1/oltp/trash/purge-jobs/:jobId',
  '/v1/oltp/governance/retention-guarantees',
  '/v1/oltp/governance/version-retentions/backfill',
  '/v1/oltp/governance/trash-purge/run',
  '/v1/oltp/files/:fileId/delivery-ticket',
  '/v1/oltp/storage/stats',
  '/v1/oltp/storage/stats/reconcile',
  '/v1/oltp/storage/duplicates',
  '/v1/oltp/storage/gc/run',
  '/v1/oltp/files/:fileId/ai-classify',
  '/v1/oltp/files/:fileId/classification',
  '/v1/oltp/files/:fileId/classification-status',
  '/v1/oltp/ai/suggestions/:suggestionId/decide',
  '/v1/oltp/governance/folder-ai-policies',
  '/v1/oltp/governance/folder-ai-policies/:folderId',
  '/v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs',
  '/v1/oltp/internal/delivery/reauthorize',
  '/v1/oltp/timeline',
  '/v1/oltp/timeline/items/:itemType/:itemId',
  '/v1/oltp/timeline/comments',
  '/v1/oltp/timeline/comments/:entryId',
  '/v1/oltp/timeline/submissions/:submissionId',
  '/v1/oltp/governance/tenant-policy',
  '/v1/oltp/governance/tenant-policy/external-share-expiry',
  '/v1/oltp/governance/tenant-policy/external-share-expiry/preview',
  '/v1/oltp/governance/share-grants/:grantId/revoke',
  '/v1/oltp/governance/dlp-rules/:ruleId',
  '/v1/oltp/governance/legal-holds',
  '/v1/oltp/governance/legal-holds/:holdId/release',
  '/v1/oltp/governance/retention-policies',
  '/v1/oltp/governance/retention-policies/:policyId',
  '/v1/oltp/governance/rules',
  '/v1/oltp/governance/workflows',
  '/v1/oltp/governance/events',
  '/v1/oltp/governance/operations/:operationId',
  '/v1/oltp/governance/operations/:operationId/cancel',
  '/v1/oltp/governance/approvals',
  '/v1/oltp/governance/approvals/:requestId/decide',
  '/v1/oltp/audit/events',
  '/v1/oltp/audit/viewer-token',
  '/v1/oltp/audit/backlog',
  '/v1/oltp/ops/health',
  '/v1/oltp/notes',
  '/v1/oltp/notes/:fileId',
  '/v1/oltp/notes/:fileId/versions',
  '/v1/oltp/notes/:fileId/versions/:versionNum/restore',
  '/v1/oltp/notes/:fileId/attachments',
  '/v1/oltp/notes/:fileId/attachments/:attachmentId',
  '/v1/oltp/sync/bootstrap',
  '/v1/oltp/sync/delta',
  '/v1/oltp/sync/uploads/init',
  '/v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex',
  '/v1/oltp/sync/uploads/:sessionId/commit',
  '/v1/oltp/sync/files/:fileId/chunks',
]);

export type SanitizedTelemetryValue = string | number | boolean;
export type SanitizedTelemetryAttributes = Record<string, SanitizedTelemetryValue>;

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_PATTERN.test(key);
}

export function containsSensitiveValue(value: string): boolean {
  if (UUID_RE.test(value.trim())) {
    return false;
  }
  for (const pattern of SENSITIVE_VALUE_PATTERNS) {
    if (pattern.test(value)) {
      return true;
    }
  }
  return false;
}

export function sanitizeTelemetryString(value: string, maxLen = MAX_ATTR_STRING_LENGTH): string {
  const cleaned = value.replace(CONTROL_CHARS_RE, ' ').trim();
  if (containsSensitiveValue(cleaned)) {
    return '[REDACTED]';
  }
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

/**
 * Scrubs arbitrary span/log attribute bags: drops sensitive keys, redacts
 * credential/email/SQL/card-like string values, strips control characters,
 * flattens only bounded scalar values, and prevents object/secret leakage.
 */
export function sanitizeTelemetryAttributes(
  attrs: Record<string, unknown> | undefined | null
): SanitizedTelemetryAttributes {
  const out: SanitizedTelemetryAttributes = {};
  if (!attrs || typeof attrs !== 'object') {
    return out;
  }

  for (const [key, rawValue] of Object.entries(attrs)) {
    if (!key || isSensitiveKey(key) || rawValue === undefined || rawValue === null) {
      continue;
    }
    if (typeof rawValue === 'string') {
      out[key] = sanitizeTelemetryString(rawValue);
    } else if (typeof rawValue === 'number') {
      if (Number.isFinite(rawValue)) {
        out[key] = rawValue;
      }
    } else if (typeof rawValue === 'boolean') {
      out[key] = rawValue;
    } else if (Array.isArray(rawValue)) {
      const scalars = rawValue
        .filter((item): item is string | number | boolean =>
          typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean'
        )
        .slice(0, 10)
        .map((item) =>
          typeof item === 'string' ? sanitizeTelemetryString(item, 48) : String(item)
        );
      out[key] = sanitizeTelemetryString(scalars.join(','));
    }
  }

  return out;
}

/**
 * Normalizes raw HTTP paths to bounded route templates so dynamic IDs and
 * query parameters never leak into metrics or spans.
 */
export function normalizeHttpRoute(_method: string, rawPath: string): string {
  const pathOnly = (rawPath.split('?')[0] ?? '/').replace(/\/+$/, '') || '/';

  if (pathOnly === '/health') return '/health';
  if (pathOnly === '/auth/login') return '/auth/login';
  if (pathOnly === '/auth/callback') return '/auth/callback';
  if (pathOnly === '/auth/logout') return '/auth/logout';
  if (pathOnly === '/api/auth/me') return '/api/auth/me';
  if (pathOnly === '/v1/oltp/auth/me') return '/v1/oltp/auth/me';
  if (pathOnly === '/v1/oltp/admin/scim-tokens') return '/v1/oltp/admin/scim-tokens';
  if (/^\/v1\/oltp\/admin\/scim-tokens\/[^/]+\/rotate$/.test(pathOnly)) {
    return '/v1/oltp/admin/scim-tokens/:tokenId/rotate';
  }
  if (/^\/v1\/oltp\/admin\/scim-tokens\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/admin/scim-tokens/:tokenId';
  }
  if (pathOnly === '/v1/oltp/api-tokens') return '/v1/oltp/api-tokens';
  if (/^\/v1\/oltp\/api-tokens\/[^/]+\/rotate$/.test(pathOnly)) {
    return '/v1/oltp/api-tokens/:tokenId/rotate';
  }
  if (/^\/v1\/oltp\/api-tokens\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/api-tokens/:tokenId';
  }
  if (pathOnly === '/scim/v2/ServiceProviderConfig') return '/scim/v2/ServiceProviderConfig';
  if (pathOnly === '/scim/v2/Users') return '/scim/v2/Users';
  if (/^\/scim\/v2\/Users\/[^/]+$/.test(pathOnly)) return '/scim/v2/Users/:id';
  if (pathOnly === '/scim/v2/Groups') return '/scim/v2/Groups';
  if (/^\/scim\/v2\/Groups\/[^/]+$/.test(pathOnly)) return '/scim/v2/Groups/:id';
  if (pathOnly === '/v1/oltp/authz/check') return '/v1/oltp/authz/check';
  if (pathOnly === '/v1/oltp/folders') return '/v1/oltp/folders';
  if (/^\/v1\/oltp\/folders\/[^/]+\/move$/.test(pathOnly)) {
    return '/v1/oltp/folders/:folderId/move';
  }
  if (pathOnly === '/v1/oltp/files') return '/v1/oltp/files';
  if (pathOnly === '/v1/oltp/files/search') return '/v1/oltp/files/search';
  if (/^\/v1\/oltp\/files\/[^/]+\/governance$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/governance';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/versions$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/versions';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/versions\/(?!prune$)[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/versions/:versionId';
  }
  if (/^\/v1\/oltp\/upload-operations\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/upload-operations/:operationId';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/purge$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/purge';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/delivery-ticket$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/delivery-ticket';
  }
  if (pathOnly === '/v1/oltp/storage/stats') {
    return '/v1/oltp/storage/stats';
  }
  if (pathOnly === '/v1/oltp/storage/stats/reconcile') {
    return '/v1/oltp/storage/stats/reconcile';
  }
  if (pathOnly === '/v1/oltp/storage/duplicates') {
    return '/v1/oltp/storage/duplicates';
  }
  if (pathOnly === '/v1/oltp/storage/gc/run') {
    return '/v1/oltp/storage/gc/run';
  }
  if (pathOnly === '/v1/oltp/internal/delivery/reauthorize') {
    return '/v1/oltp/internal/delivery/reauthorize';
  }
  if (pathOnly === '/v1/oltp/mcp/audit-and-verify') {
    return '/v1/oltp/mcp/audit-and-verify';
  }
  if (pathOnly === '/v1/oltp/timeline') return '/v1/oltp/timeline';
  if (/^\/v1\/oltp\/files\/[^/]+\/ai-classify$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/ai-classify';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/classification$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/classification';
  }
  if (/^\/v1\/oltp\/ai\/suggestions\/[^/]+\/decide$/.test(pathOnly)) {
    return '/v1/oltp/ai/suggestions/:suggestionId/decide';
  }
  if (/^\/v1\/oltp\/timeline\/items\/(?:file|folder)\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/timeline/items/:itemType/:itemId';
  }
  if (pathOnly === '/v1/oltp/timeline/comments') return '/v1/oltp/timeline/comments';
  if (/^\/v1\/oltp\/timeline\/comments\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/timeline/comments/:entryId';
  }
  if (/^\/v1\/oltp\/timeline\/submissions\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/timeline/submissions/:submissionId';
  }
  if (pathOnly === '/v1/oltp/governance/tenant-policy') {
    return '/v1/oltp/governance/tenant-policy';
  }
  if (pathOnly === '/v1/oltp/governance/tenant-policy/external-share-expiry') {
    return '/v1/oltp/governance/tenant-policy/external-share-expiry';
  }
  if (pathOnly === '/v1/oltp/governance/tenant-policy/external-share-expiry/preview') {
    return '/v1/oltp/governance/tenant-policy/external-share-expiry/preview';
  }
  if (/^\/v1\/oltp\/governance\/share-grants\/[^/]+\/revoke$/.test(pathOnly)) {
    return '/v1/oltp/governance/share-grants/:grantId/revoke';
  }
  if (/^\/v1\/oltp\/governance\/dlp-rules\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/governance/dlp-rules/:ruleId';
  }
  if (pathOnly === '/v1/oltp/governance/legal-holds') {
    return '/v1/oltp/governance/legal-holds';
  }
  if (/^\/v1\/oltp\/governance\/legal-holds\/[^/]+\/release$/.test(pathOnly)) {
    return '/v1/oltp/governance/legal-holds/:holdId/release';
  }
  if (pathOnly === '/v1/oltp/governance/retention-policies') {
    return '/v1/oltp/governance/retention-policies';
  }
  if (/^\/v1\/oltp\/governance\/retention-policies\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/governance/retention-policies/:policyId';
  }
  if (pathOnly === '/v1/oltp/governance/rules') {
    return '/v1/oltp/governance/rules';
  }
  if (pathOnly === '/v1/oltp/governance/workflows') {
    return '/v1/oltp/governance/workflows';
  }
  if (pathOnly === '/v1/oltp/governance/events') {
    return '/v1/oltp/governance/events';
  }
  if (/^\/v1\/oltp\/governance\/operations\/[^/]+\/cancel$/.test(pathOnly)) {
    return '/v1/oltp/governance/operations/:operationId/cancel';
  }
  if (/^\/v1\/oltp\/governance\/operations\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/governance/operations/:operationId';
  }
  if (pathOnly === '/v1/oltp/governance/approvals') {
    return '/v1/oltp/governance/approvals';
  }
  if (/^\/v1\/oltp\/governance\/approvals\/[^/]+\/decide$/.test(pathOnly)) {
    return '/v1/oltp/governance/approvals/:requestId/decide';
  }
  if (pathOnly === '/v1/oltp/audit/events') return '/v1/oltp/audit/events';
  if (pathOnly === '/v1/oltp/audit/viewer-token') return '/v1/oltp/audit/viewer-token';
  if (pathOnly === '/v1/oltp/audit/backlog') return '/v1/oltp/audit/backlog';
  if (pathOnly === '/v1/oltp/ops/health') return '/v1/oltp/ops/health';
  if (pathOnly === '/v1/oltp/notes') return '/v1/oltp/notes';
  if (/^\/v1\/oltp\/notes\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/notes/:fileId';
  }
  if (/^\/v1\/oltp\/notes\/[^/]+\/versions$/.test(pathOnly)) {
    return '/v1/oltp/notes/:fileId/versions';
  }
  if (/^\/v1\/oltp\/notes\/[^/]+\/versions\/[^/]+\/restore$/.test(pathOnly)) {
    return '/v1/oltp/notes/:fileId/versions/:versionNum/restore';
  }
  if (/^\/v1\/oltp\/notes\/[^/]+\/attachments$/.test(pathOnly)) {
    return '/v1/oltp/notes/:fileId/attachments';
  }
  if (/^\/v1\/oltp\/notes\/[^/]+\/attachments\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/notes/:fileId/attachments/:attachmentId';
  }
  if (pathOnly === '/api/health') return '/api/health';
  if (pathOnly === '/auth/dev-accounts') return '/auth/dev-accounts';
  if (pathOnly === '/auth/dev-login') return '/auth/dev-login';
  if (pathOnly === '/api/auth/tos') return '/api/auth/tos';
  if (pathOnly === '/api/sync/bootstrap') return '/api/sync/bootstrap';
  if (pathOnly === '/api/sync/delta') return '/api/sync/delta';
  if (pathOnly === '/api/sync/ws-ticket') return '/api/sync/ws-ticket';
  if (pathOnly === '/api/folders') return '/api/folders';
  if (pathOnly === '/api/folders/roots') return '/api/folders/roots';
  if (pathOnly === '/api/folders/trash') return '/api/folders/trash';
  if (/^\/api\/folders\/[^/]+\/children$/.test(pathOnly)) {
    return '/api/folders/:folderId/children';
  }
  if (/^\/api\/folders\/[^/]+\/breadcrumbs$/.test(pathOnly)) {
    return '/api/folders/:folderId/breadcrumbs';
  }
  if (/^\/api\/folders\/[^/]+\/move$/.test(pathOnly)) {
    return '/api/folders/:folderId/move';
  }
  if (/^\/api\/folders\/[^/]+$/.test(pathOnly)) {
    return '/api/folders/:folderId';
  }
  if (pathOnly === '/api/files/upload-init') return '/api/files/upload-init';
  if (/^\/api\/files\/upload-put\/[^/]+$/.test(pathOnly)) {
    return '/api/files/upload-put/:sessionId';
  }
  if (pathOnly === '/api/files/upload-complete') return '/api/files/upload-complete';
  if (/^\/api\/files\/[^/]+\/content-url$/.test(pathOnly)) {
    return '/api/files/:fileId/content-url';
  }
  if (/^\/api\/files\/[^/]+\/versions\/prune$/.test(pathOnly)) {
    return '/api/files/:fileId/versions/prune';
  }
  if (/^\/api\/files\/[^/]+\/versions\/[^/]+\/restore-preview$/.test(pathOnly)) {
    return '/api/files/:fileId/versions/:versionId/restore-preview';
  }
  if (/^\/api\/files\/[^/]+\/versions\/[^/]+\/restore$/.test(pathOnly)) {
    return '/api/files/:fileId/versions/:versionId/restore';
  }
  if (/^\/api\/files\/[^/]+\/versions\/[^/]+\/content-url$/.test(pathOnly)) {
    return '/api/files/:fileId/versions/:versionId/content-url';
  }
  if (/^\/api\/files\/[^/]+\/versions\/[^/]+\/content$/.test(pathOnly)) {
    return '/api/files/:fileId/versions/:versionId/content';
  }
  if (pathOnly === '/api/trash/restore-preview') return '/api/trash/restore-preview';
  if (pathOnly === '/api/trash/restore') return '/api/trash/restore';
  if (pathOnly === '/api/trash/bulk-purge') return '/api/trash/bulk-purge';
  if (/^\/api\/trash\/purge-jobs\/[^/]+$/.test(pathOnly)) {
    return '/api/trash/purge-jobs/:jobId';
  }
  if (/^\/api\/folders\/[^/]+\/purge$/.test(pathOnly)) {
    return '/api/folders/:folderId/purge';
  }
  if (pathOnly === '/api/governance/retention-guarantees') {
    return '/api/governance/retention-guarantees';
  }
  if (pathOnly === '/api/governance/version-retentions/backfill') {
    return '/api/governance/version-retentions/backfill';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/versions\/prune$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/versions/prune';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/versions\/[^/]+\/restore-preview$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/versions/:versionId/restore-preview';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/versions\/[^/]+\/restore$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/versions/:versionId/restore';
  }
  if (/^\/v1\/oltp\/folders\/[^/]+\/purge$/.test(pathOnly)) {
    return '/v1/oltp/folders/:folderId/purge';
  }
  if (pathOnly === '/v1/oltp/trash/restore-preview') return '/v1/oltp/trash/restore-preview';
  if (pathOnly === '/v1/oltp/trash/restore') return '/v1/oltp/trash/restore';
  if (pathOnly === '/v1/oltp/trash/bulk-purge') return '/v1/oltp/trash/bulk-purge';
  if (/^\/v1\/oltp\/trash\/purge-jobs\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/trash/purge-jobs/:jobId';
  }
  if (pathOnly === '/v1/oltp/governance/retention-guarantees') {
    return '/v1/oltp/governance/retention-guarantees';
  }
  if (pathOnly === '/v1/oltp/governance/version-retentions/backfill') {
    return '/v1/oltp/governance/version-retentions/backfill';
  }
  if (pathOnly === '/v1/oltp/governance/trash-purge/run') {
    return '/v1/oltp/governance/trash-purge/run';
  }
  if (/^\/api\/upload-operations\/[^/]+$/.test(pathOnly)) {
    return '/api/upload-operations/:operationId';
  }
  if (/^\/api\/files\/[^/]+\/versions$/.test(pathOnly)) {
    return '/api/files/:fileId/versions';
  }
  if (/^\/api\/files\/[^/]+\/classification-status$/.test(pathOnly)) {
    return '/api/files/:fileId/classification-status';
  }
  if (/^\/api\/files\/[^/]+\/content$/.test(pathOnly)) {
    return '/api/files/:fileId/content';
  }
  if (/^\/api\/files\/[^/]+$/.test(pathOnly)) {
    return '/api/files/:fileId';
  }
  if (
    /^\/api\/items\/(?:file|folder)\/[^/]+\/timeline\/submissions\/[^/]+$/.test(
      pathOnly
    )
  ) {
    return '/api/items/:itemType/:itemId/timeline/submissions/:submissionId';
  }
  if (/^\/api\/items\/(?:file|folder)\/[^/]+\/timeline\/comments$/.test(pathOnly)) {
    return '/api/items/:itemType/:itemId/timeline/comments';
  }
  if (/^\/api\/items\/(?:file|folder)\/[^/]+\/timeline$/.test(pathOnly)) {
    return '/api/items/:itemType/:itemId/timeline';
  }
  if (/^\/api\/comments\/[^/]+$/.test(pathOnly)) {
    return '/api/comments/:commentId';
  }
  if (/^\/api\/notes\/[^/]+\/versions\/[^/]+\/restore$/.test(pathOnly)) {
    return '/api/notes/:fileId/versions/:versionNum/restore';
  }
  if (/^\/api\/notes\/[^/]+\/versions$/.test(pathOnly)) {
    return '/api/notes/:fileId/versions';
  }
  if (/^\/api\/notes\/[^/]+\/attachments\/[^/]+$/.test(pathOnly)) {
    return '/api/notes/:fileId/attachments/:attachmentId';
  }
  if (/^\/api\/notes\/[^/]+\/attachments$/.test(pathOnly)) {
    return '/api/notes/:fileId/attachments';
  }
  if (/^\/api\/notes\/[^/]+$/.test(pathOnly)) {
    return '/api/notes/:fileId';
  }
  if (pathOnly === '/api/notes') return '/api/notes';
  if (pathOnly === '/api/governance/rules') return '/api/governance/rules';
  if (pathOnly === '/api/governance/workflows') return '/api/governance/workflows';
  if (pathOnly === '/api/governance/events') return '/api/governance/events';
  if (/^\/api\/governance\/operations\/[^/]+\/cancel$/.test(pathOnly)) {
    return '/api/governance/operations/:operationId/cancel';
  }
  if (/^\/api\/governance\/operations\/[^/]+$/.test(pathOnly)) {
    return '/api/governance/operations/:operationId';
  }
  if (/^\/api\/governance\/approvals\/[^/]+\/decide$/.test(pathOnly)) {
    return '/api/governance/approvals/:requestId/decide';
  }
  if (pathOnly === '/api/governance/approvals') return '/api/governance/approvals';
  if (pathOnly === '/api/permissions') return '/api/permissions';
  if (/^\/api\/permissions\/[^/]+$/.test(pathOnly)) {
    return '/api/permissions/:permissionId';
  }
  if (pathOnly === '/api/principals/search') return '/api/principals/search';
  if (pathOnly === '/api/search') return '/api/search';
  if (pathOnly === '/api/shared-items') return '/api/shared-items';
  if (pathOnly === '/api/favorites') return '/api/favorites';
  if (pathOnly === '/api/collections') return '/api/collections';
  if (pathOnly === '/api/recents/touch') return '/api/recents/touch';
  if (pathOnly === '/api/notifications') return '/api/notifications';
  if (pathOnly === '/api/notifications/unread-count') {
    return '/api/notifications/unread-count';
  }
  if (pathOnly === '/api/admin/scim-tokens') return '/api/admin/scim-tokens';
  if (/^\/api\/admin\/scim-tokens\/[^/]+\/rotate$/.test(pathOnly)) {
    return '/api/admin/scim-tokens/:tokenId/rotate';
  }
  if (/^\/api\/admin\/scim-tokens\/[^/]+\/revoke$/.test(pathOnly)) {
    return '/api/admin/scim-tokens/:tokenId/revoke';
  }
  if (pathOnly === '/api/admin/external-share-expiry') {
    return '/api/admin/external-share-expiry';
  }
  if (pathOnly === '/api/admin/external-share-expiry/preview') {
    return '/api/admin/external-share-expiry/preview';
  }
  if (pathOnly === '/api/admin/external-share-grants') {
    return '/api/admin/external-share-grants';
  }
  if (/^\/api\/share-grants\/[^/]+\/revoke$/.test(pathOnly)) {
    return '/api/share-grants/:grantId/revoke';
  }
  if (pathOnly === '/api/admin/folder-ai-policies') {
    return '/api/admin/folder-ai-policies';
  }
  if (/^\/api\/admin\/folder-ai-policies\/[^/]+\/cancel-queued-jobs$/.test(pathOnly)) {
    return '/api/admin/folder-ai-policies/:folderId/cancel-queued-jobs';
  }
  if (/^\/api\/admin\/folder-ai-policies\/[^/]+$/.test(pathOnly)) {
    return '/api/admin/folder-ai-policies/:folderId';
  }
  if (/^\/v1\/oltp\/files\/[^/]+\/classification-status$/.test(pathOnly)) {
    return '/v1/oltp/files/:fileId/classification-status';
  }
  if (pathOnly === '/v1/oltp/governance/folder-ai-policies') {
    return '/v1/oltp/governance/folder-ai-policies';
  }
  if (/^\/v1\/oltp\/governance\/folder-ai-policies\/[^/]+\/cancel-queued-jobs$/.test(pathOnly)) {
    return '/v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs';
  }
  if (/^\/v1\/oltp\/governance\/folder-ai-policies\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/governance/folder-ai-policies/:folderId';
  }
  if (pathOnly === '/api/api-tokens') return '/api/api-tokens';
  if (/^\/api\/api-tokens\/[^/]+\/rotate$/.test(pathOnly)) {
    return '/api/api-tokens/:tokenId/rotate';
  }
  if (/^\/api\/api-tokens\/[^/]+$/.test(pathOnly)) {
    return '/api/api-tokens/:tokenId';
  }
  if (pathOnly === '/v1/oltp/sync/bootstrap') {
    return '/v1/oltp/sync/bootstrap';
  }
  if (pathOnly === '/v1/oltp/sync/delta') {
    return '/v1/oltp/sync/delta';
  }
  if (pathOnly === '/v1/oltp/sync/uploads/init') {
    return '/v1/oltp/sync/uploads/init';
  }
  if (/^\/v1\/oltp\/sync\/uploads\/[^/]+\/chunks\/[^/]+$/.test(pathOnly)) {
    return '/v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex';
  }
  if (/^\/v1\/oltp\/sync\/uploads\/[^/]+\/commit$/.test(pathOnly)) {
    return '/v1/oltp/sync/uploads/:sessionId/commit';
  }
  if (/^\/v1\/oltp\/sync\/files\/[^/]+\/chunks$/.test(pathOnly)) {
    return '/v1/oltp/sync/files/:fileId/chunks';
  }

  return 'other';
}

export function httpStatusClass(statusCode: number): string {
  if (!Number.isFinite(statusCode) || statusCode < 100 || statusCode >= 600) {
    return 'other';
  }
  return `${Math.floor(statusCode / 100)}xx`;
}

/**
 * Enforces strict low-cardinality metric labels (`OBS-03` / `AC-28`).
 * High-cardinality identifiers (`tenant_id`, `user_id`, `file_id`,
 * `operation_id`, `request_id`, `correlation_id`, `event_id`, etc.) are
 * always dropped.
 */
export function sanitizeMetricLabels(
  labels: Record<string, unknown> | undefined | null
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!labels || typeof labels !== 'object') {
    return out;
  }

  for (const [key, raw] of Object.entries(labels)) {
    if (typeof raw !== 'string') continue;
    const val = raw.trim();

    switch (key) {
      case 'http.route':
        out[key] = KNOWN_ROUTE_TEMPLATES.has(val) ? val : 'other';
        break;
      case 'http.method': {
        const upper = val.toUpperCase();
        out[key] = ALLOWED_HTTP_METHODS.has(upper) ? upper : 'other';
        break;
      }
      case 'http.status_class':
        out[key] = ALLOWED_STATUS_CLASSES.has(val) ? val : 'other';
        break;
      case 'outbox.sink':
        out[key] = ALLOWED_OUTBOX_SINKS.has(val) ? val : 'other';
        break;
      case 'outbox.outcome':
        out[key] = ALLOWED_OUTBOX_OUTCOMES.has(val) ? val : 'other';
        break;
      case 'outbox.reason':
        out[key] =
          SAFE_SHORT_CODE_RE.test(val) && !containsSensitiveValue(val) ? val : 'other';
        break;
      case 'authz.outcome':
        out[key] = ALLOWED_AUTHZ_OUTCOMES.has(val) ? val : 'other';
        break;
      default:
        // Reject all unknown or high-cardinality keys.
        break;
    }
  }

  return out;
}

export interface StructuredLogInput {
  level: 'info' | 'warn' | 'error';
  event: string;
  correlationId?: string;
  traceId?: string;
  spanId?: string;
  operationId?: string;
  fields?: Record<string, unknown>;
}

const SAFE_CORRELATION_RE = /^[A-Za-z0-9._-]{1,128}$/;

export function resolveSafeCorrelationId(rawHeader: string | undefined | null): string | undefined {
  if (!rawHeader) return undefined;
  const trimmed = rawHeader.trim();
  if (!SAFE_CORRELATION_RE.test(trimmed) || containsSensitiveValue(trimmed)) {
    return undefined;
  }
  return trimmed;
}

export function sanitizeStructuredLogEntry(input: StructuredLogInput): Record<string, unknown> {
  const safeFields = sanitizeTelemetryAttributes(input.fields);
  const entry: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level: input.level,
    event: sanitizeTelemetryString(input.event, 64),
  };

  if (input.correlationId && SAFE_CORRELATION_RE.test(input.correlationId)) {
    entry.correlationId = input.correlationId;
  }
  if (input.traceId && /^[0-9a-f]{32}$/i.test(input.traceId)) {
    entry.traceId = input.traceId;
  }
  if (input.spanId && /^[0-9a-f]{16}$/i.test(input.spanId)) {
    entry.spanId = input.spanId;
  }
  if (input.operationId && SAFE_CORRELATION_RE.test(input.operationId)) {
    entry.operationId = input.operationId;
  }

  for (const [k, v] of Object.entries(safeFields)) {
    if (!(k in entry)) {
      entry[k] = v;
    }
  }

  return entry;
}
