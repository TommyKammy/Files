import {
  containsSensitiveValue,
  sanitizeStructuredLogEntry,
} from '../observability/telemetry-sanitizer.js';

export type DenialOperationKind = 'read' | 'write';

export type Hidden404Kind =
  | 'file'
  | 'file_version'
  | 'file_version_prune'
  | 'folder'
  | 'folder_move'
  | 'upload_init'
  | 'upload_session'
  | 'upload_operation'
  | 'permission_create'
  | 'permission_id'
  | 'permission_delete_id'
  | 'permission_query'
  | 'note'
  | 'note_create'
  | 'note_attachment'
  | 'timeline_item'
  | 'timeline_comment'
  | 'api_token'
  | 'scim_token'
  | 'dlp_rule'
  | 'governance_op'
  | 'governance_approval'
  | 'purge_job'
  | 'trash_restore'
  | 'trash_bulk_purge'
  | 'file_or_folder_deleted'
  | 'share_grant';

export interface Hidden404DenialMetadata {
  readonly targetType: string;
  readonly targetId: string | null;
  readonly targetIds: readonly string[];
  readonly reason: string;
}

const hidden404DenialWeakMap = new WeakMap<object, Hidden404DenialMetadata>();

export function attachHidden404Denial<T extends object>(
  error: T,
  metadata: Hidden404DenialMetadata
): T {
  hidden404DenialWeakMap.set(error, metadata);
  return error;
}

export function getAttachedHidden404Denial(
  error: unknown
): Hidden404DenialMetadata | undefined {
  if (error && typeof error === 'object') {
    return hidden404DenialWeakMap.get(error);
  }
  return undefined;
}

export interface RouteDenialOperation {
  readonly action: string;
  readonly operationKind: DenialOperationKind;
  readonly targetType: string;
  readonly hidden404Kind?: Hidden404Kind;
}

export interface RequestTargetDiscriminators {
  readonly targetType?: 'file' | 'folder';
  readonly itemType?: 'file' | 'folder';
  readonly intent?: 'preview' | 'download';
  readonly conflictPolicy?: 'fail' | 'rename' | 'overwrite' | 'new_version';
}

export interface RequestTargetContext {
  readonly params: Readonly<Record<string, string>>;
  readonly query: Readonly<Record<string, string>>;
  readonly bodyTargetIds: readonly string[];
  readonly bodyTargetFields: Readonly<Record<string, string>>;
  readonly discriminators: RequestTargetDiscriminators;
}

export type SecurityOperationalEventName =
  | 'security.auth_credential_rejected'
  | 'security.csrf_rejected'
  | 'security.auth_login_failed'
  | 'security.denial_audit_failed';

export type SecurityOperationalLogSink = (entry: Record<string, unknown>) => void;

/**
 * Exceeds every route's maximum batch array size (`fileIds <= 500`, `folderIds <= 100`)
 * so refusal audit logs never silently truncate target IDs (`C-06c` / Issue #45).
 */
export const MAX_AUDIT_TARGET_IDS = 2_000;

const SAFE_TARGET_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SAFE_REASON_CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const MAX_EXTRACT_DEPTH = 5;

const NON_ID_ROUTE_PARAMS = new Set(['chunkIndex', 'itemType', 'versionNum']);

const EXCLUDED_SECRET_KEYS = new Set([
  'token',
  'rawToken',
  'apiToken',
  'accessToken',
  'idToken',
  'refreshToken',
  'sessionToken',
  'csrfToken',
  'unlockToken',
  'viewerToken',
  'state',
  'nonce',
  'code',
  'codeVerifier',
  'password',
  'passwd',
  'secret',
  'clientSecret',
  'webhookSecretHash',
  'siemHmacKeyEncrypted',
  'providerApiKey',
  'signedUrl',
  'objectKey',
]);

function isExcludedSecretKey(key: string): boolean {
  if (EXCLUDED_SECRET_KEYS.has(key)) return true;
  const lower = key.toLowerCase();
  if (lower === 'tokenid' || lower === 'tokenids' || lower === 'token_id' || lower === 'token_ids') {
    return false;
  }
  return (
    lower.includes('password') ||
    lower.includes('secret') ||
    lower.includes('verifier') ||
    lower.includes('apikey') ||
    lower.includes('api_key') ||
    lower.includes('hmac') ||
    lower.includes('signedurl') ||
    lower.includes('signed_url') ||
    lower.includes('objectkey') ||
    lower.includes('object_key') ||
    lower.includes('credential')
  );
}

/**
 * Identifies scalar/array field names that carry target resource identifiers
 * (`id`, `folderId`, `parentId`, `targetParentId`, `fileIds`, `folder_id`, etc.)
 * while explicitly excluding secret/credential/nonce fields.
 */
export function isTargetIdKey(key: string): boolean {
  if (!key || isExcludedSecretKey(key)) return false;
  if (key === 'id' || key === 'ids') return true;
  if (key.endsWith('Id') || key.endsWith('Ids')) return true;
  if (key.endsWith('_id') || key.endsWith('_ids')) return true;
  return false;
}

/**
 * Validates a candidate target identifier before persisting it in `audit_logs`.
 * Rejects control characters, overly long values, whitespace, and sensitive patterns
 * (emails, JWTs, API tokens, SQL snippets, long digit runs).
 */
export function validateTargetId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  if (!raw || !SAFE_TARGET_ID_RE.test(raw)) return null;
  if (containsSensitiveValue(raw)) return null;
  return raw;
}

function validateRequestTargetId(raw: unknown, allowTrim: boolean): string | null {
  if (typeof raw !== 'string') return null;
  return validateTargetId(allowTrim ? raw.trim() : raw);
}

/**
 * Exact route/source/field combinations whose handlers call `.trim()` (or
 * `normalizeUploadOperationId` / `normalizeExpectedBaseVersionId`) before
 * querying PostgreSQL. All other identifiers preserve exact request identity
 * so whitespace-padded inputs (e.g. `GET /api/files/%20<fileId>%20`) never
 * misclassify a missing-item 404 as a hidden authorization denial.
 */
const TRIMMED_ID_PARAMS_BY_ROUTE: Readonly<Record<string, ReadonlySet<string>>> = {
  '/api/items/:itemType/:itemId/timeline': new Set(['itemId']),
  '/api/items/:itemType/:itemId/timeline/comments': new Set(['itemId']),
  '/api/items/:itemType/:itemId/timeline/submissions/:submissionId': new Set(['itemId']),
  '/api/upload-operations/:operationId': new Set(['operationId']),
  '/v1/oltp/upload-operations/:operationId': new Set(['operationId']),
  '/v1/oltp/files/:fileId/versions/:versionId': new Set(['fileId', 'versionId']),
};

const TRIMMED_ID_QUERY_BY_ROUTE: Readonly<Record<string, ReadonlySet<string>>> = {
  '/api/permissions': new Set(['targetId']),
  '/v1/oltp/timeline': new Set(['itemId']),
  '/v1/oltp/timeline/submissions/:submissionId': new Set(['itemId']),
  '/v1/oltp/sync/bootstrap': new Set(['folderId']),
  '/v1/oltp/sync/delta': new Set(['folderId']),
  '/api/folders/:folderId/purge': new Set(['operationId']),
  '/v1/oltp/folders/:folderId/purge': new Set(['operationId']),
  '/v1/oltp/audit/events': new Set(['targetId']),
  '/api/search': new Set(['folderId', 'ownerId']),
  '/v1/oltp/files/search': new Set(['subtreeAncestorId']),
};

const TRIMMED_ID_BODY_BY_ROUTE: Readonly<Record<string, ReadonlySet<string>>> = {
  '/api/folders': new Set(['parentId']),
  '/api/folders/:folderId/move': new Set(['targetParentId']),
  '/api/files/upload-init': new Set([
    'folderId',
    'targetFileId',
    'expectedBaseVersionId',
    'operationId',
  ]),
  '/api/files/upload-complete': new Set(['versionId', 'operationId']),
  '/api/permissions': new Set(['targetId', 'granteeId']),
  '/v1/oltp/timeline/comments': new Set(['itemId']),
  '/api/trash/restore-preview': new Set(['targetId']),
  '/api/trash/restore': new Set(['targetId']),
  '/v1/oltp/trash/restore-preview': new Set(['targetId']),
  '/v1/oltp/trash/restore': new Set(['targetId']),
  '/api/governance/version-retentions/backfill': new Set(['folderId']),
  '/v1/oltp/governance/version-retentions/backfill': new Set(['folderId']),
  '/api/trash/bulk-purge': new Set(['operationId']),
  '/v1/oltp/trash/bulk-purge': new Set(['operationId']),
  '/v1/oltp/files/:fileId/delivery-ticket': new Set(['versionId', 'shareGrantId']),
  '/v1/oltp/sync/uploads/init': new Set(['expectedFileId']),
  '/api/files/:fileId/versions/:versionId/restore': new Set(['expectedCurrentVersionId']),
  '/v1/oltp/files/:fileId/versions/:versionId/restore': new Set(['expectedCurrentVersionId']),
  '/api/folders/:folderId/purge': new Set(['operationId']),
  '/v1/oltp/folders/:folderId/purge': new Set(['operationId']),
  '/v1/oltp/files/:fileId/ai-classify': new Set(['operationId']),
  '/api/governance/workflows': new Set(['definitionId', 'pinnedRuleId', 'approvalPolicyId']),
  '/v1/oltp/governance/workflows': new Set(['definitionId', 'pinnedRuleId', 'approvalPolicyId']),
  '/api/governance/events': new Set(['targetFileId', 'definitionId']),
  '/v1/oltp/governance/events': new Set(['targetFileId', 'definitionId']),
  '/v1/oltp/governance/legal-holds': new Set(['targetId']),
  '/v1/oltp/audit/viewer-token': new Set(['targetId']),
  '/v1/oltp/mcp/audit-and-verify': new Set([
    'fileId',
    'versionId',
    'expectedCurrentVersionId',
    'folderId',
  ]),
};

const TRIMMED_ID_BODY_ARRAY_BY_ROUTE: Readonly<Record<string, ReadonlySet<string>>> = {
  '/api/governance/version-retentions/backfill': new Set(['fileIds']),
  '/v1/oltp/governance/version-retentions/backfill': new Set(['fileIds']),
  '/api/files/:fileId/versions/prune': new Set(['versionIds']),
  '/v1/oltp/files/:fileId/versions/prune': new Set(['versionIds']),
  '/api/trash/bulk-purge': new Set(['fileIds']),
  '/v1/oltp/trash/bulk-purge': new Set(['fileIds']),
  '/api/api-tokens': new Set(['folderIds']),
  '/v1/oltp/api-tokens': new Set(['folderIds']),
  '/api/admin/folder-ai-policies/:folderId': new Set(['allowedRouteIds']),
  '/v1/oltp/governance/folder-ai-policies/:folderId': new Set(['allowedRouteIds']),
  '/v1/oltp/mcp/audit-and-verify': new Set([
    'deliveredVersionIds',
    'deliveredFileIds',
    'deliveredFileCurrentVersionIds',
  ]),
};

const TRIMMED_ID_BODY_NESTED_PATHS_BY_ROUTE: Readonly<
  Record<string, readonly (readonly string[])[]>
> = {
  '/api/governance/events': [['actionPayload', 'targetFolderId']],
  '/v1/oltp/governance/events': [['actionPayload', 'targetFolderId']],
};

function matchesNestedPath(
  path: readonly string[],
  allowedPaths: readonly (readonly string[])[] | undefined
): boolean {
  if (!allowedPaths) return false;
  return allowedPaths.some(
    (allowed) => allowed.length === path.length && allowed.every((seg, i) => seg === path[i])
  );
}

export function sanitizeDenialReasonCode(raw: unknown, fallback = 'FORBIDDEN'): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_REASON_CODE_RE.test(trimmed)) return fallback;
  if (containsSensitiveValue(trimmed)) return fallback;
  return trimmed;
}

function pushUniqueId(out: string[], seen: Set<string>, candidate: string | null): void {
  if (!candidate || seen.has(candidate) || out.length >= MAX_AUDIT_TARGET_IDS) return;
  seen.add(candidate);
  out.push(candidate);
}

const UPLOAD_OPERATION_ROUTES = new Set<string>([
  '/api/upload-operations/:operationId',
  '/v1/oltp/upload-operations/:operationId',
  '/api/files/upload-init',
  '/api/files/upload-complete',
]);

const UPLOAD_OP_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function normalizeAuditTargetField(
  key: string,
  valid: string,
  normalizeUploadOpId: boolean
): string {
  return normalizeUploadOpId && key === 'operationId' && UPLOAD_OP_UUID_RE.test(valid)
    ? valid.toLowerCase()
    : valid;
}

function collectBodyTargetIds(
  value: unknown,
  depth: number,
  out: string[],
  seen: Set<string>,
  bodyTargetFields: Record<string, string>,
  normalizeUploadOpId: boolean,
  trimmedBodyFields?: ReadonlySet<string>,
  trimmedBodyArrayFields?: ReadonlySet<string>,
  trimmedNestedPaths?: readonly (readonly string[])[],
  objectPath: readonly string[] | null = []
): void {
  if (depth > MAX_EXTRACT_DEPTH || out.length >= MAX_AUDIT_TARGET_IDS) return;
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (out.length >= MAX_AUDIT_TARGET_IDS) return;
      if (item && typeof item === 'object') {
        collectBodyTargetIds(
          item,
          depth + 1,
          out,
          seen,
          bodyTargetFields,
          normalizeUploadOpId,
          trimmedBodyFields,
          trimmedBodyArrayFields,
          trimmedNestedPaths,
          null
        );
      }
    }
    return;
  }
  const obj = value as Record<string, unknown>;
  for (const [key, fieldVal] of Object.entries(obj)) {
    if (out.length >= MAX_AUDIT_TARGET_IDS) return;
    if (isExcludedSecretKey(key)) continue;
    const fieldPath: readonly string[] | null =
      objectPath === null ? null : [...objectPath, key];
    if (isTargetIdKey(key)) {
      if (typeof fieldVal === 'string') {
        const allowTrim =
          (depth === 0 && Boolean(trimmedBodyFields?.has(key))) ||
          (fieldPath !== null && matchesNestedPath(fieldPath, trimmedNestedPaths));
        const valid = validateRequestTargetId(fieldVal, allowTrim);
        if (valid) {
          const normalized = normalizeAuditTargetField(key, valid, normalizeUploadOpId);
          pushUniqueId(out, seen, normalized);
          if (depth === 0 && !(key in bodyTargetFields)) {
            bodyTargetFields[key] = normalized;
          }
        }
      } else if (Array.isArray(fieldVal)) {
        const allowArrayTrim = depth === 0 && Boolean(trimmedBodyArrayFields?.has(key));
        for (const elem of fieldVal) {
          if (out.length >= MAX_AUDIT_TARGET_IDS) return;
          const valid = validateRequestTargetId(elem, allowArrayTrim);
          pushUniqueId(
            out,
            seen,
            valid ? normalizeAuditTargetField(key, valid, normalizeUploadOpId) : null
          );
        }
      }
      continue;
    }
    if (fieldVal && typeof fieldVal === 'object') {
      collectBodyTargetIds(
        fieldVal,
        depth + 1,
        out,
        seen,
        bodyTargetFields,
        normalizeUploadOpId,
        trimmedBodyFields,
        trimmedBodyArrayFields,
        trimmedNestedPaths,
        Array.isArray(fieldVal) ? null : fieldPath
      );
    }
  }
}

/**
 * Extracts named `:param` segments from a matched route template and concrete pathname,
 * independently of Hono's currently executing middleware index (`P1-01`).
 */
export function extractRouteTemplateParams(
  routeTemplate: string,
  pathname: string
): Record<string, string> {
  const out: Record<string, string> = {};
  const tplPath = routeTemplate.split('?')[0] ?? '';
  const actualPath = pathname.split('?')[0] ?? '';
  if (!tplPath || !actualPath) return out;
  const tplParts = tplPath.split('/');
  const actualParts = actualPath.split('/');
  if (tplParts.length !== actualParts.length) return out;
  for (let i = 0; i < tplParts.length; i += 1) {
    const tplSeg = tplParts[i] ?? '';
    const actualSeg = actualParts[i] ?? '';
    if (!tplSeg.startsWith(':') || tplSeg.length <= 1 || !actualSeg) continue;
    const paramName = tplSeg.slice(1);
    let decoded = actualSeg;
    try {
      decoded = decodeURIComponent(actualSeg);
    } catch {
      continue;
    }
    if (decoded) out[paramName] = decoded;
  }
  return out;
}

function asTargetTypeDiscriminator(raw: unknown): 'file' | 'folder' | undefined {
  return raw === 'file' || raw === 'folder' ? raw : undefined;
}

function asIntentDiscriminator(raw: unknown): 'preview' | 'download' | undefined {
  return raw === 'preview' || raw === 'download' ? raw : undefined;
}

function asConflictPolicyDiscriminator(
  raw: unknown
): 'fail' | 'rename' | 'overwrite' | 'new_version' | undefined {
  return raw === 'fail' || raw === 'rename' || raw === 'overwrite' || raw === 'new_version'
    ? raw
    : undefined;
}

export function extractRequestTargetContext(input: {
  params?: Record<string, string | undefined>;
  url?: string;
  routeTemplate?: string;
  body?: unknown;
}): { targetIds: string[]; context: RequestTargetContext } {
  const out: string[] = [];
  const seen = new Set<string>();
  const params: Record<string, string> = {};
  const query: Record<string, string> = {};
  const bodyTargetIds: string[] = [];
  const bodyTargetFields: Record<string, string> = {};
  const mergedParams: Record<string, string | undefined> = {};

  let parsedUrl: URL | null = null;
  if (input.url) {
    try {
      parsedUrl = new URL(input.url);
    } catch {
      parsedUrl = null;
    }
  }

  if (input.routeTemplate && parsedUrl) {
    const tplParams = extractRouteTemplateParams(input.routeTemplate, parsedUrl.pathname);
    for (const [key, val] of Object.entries(tplParams)) {
      mergedParams[key] = val;
    }
  }
  if (input.params) {
    for (const [key, val] of Object.entries(input.params)) {
      if (typeof val === 'string' && val.length > 0) {
        mergedParams[key] = val;
      }
    }
  }

  let targetTypeDisc: 'file' | 'folder' | undefined;
  let itemTypeDisc: 'file' | 'folder' | undefined;
  let intentDisc: 'preview' | 'download' | undefined;
  let conflictPolicyDisc: 'fail' | 'rename' | 'overwrite' | 'new_version' | undefined;
  const normalizeUploadOpId =
    input.routeTemplate !== undefined && UPLOAD_OPERATION_ROUTES.has(input.routeTemplate);
  const trimmedParams =
    input.routeTemplate !== undefined
      ? TRIMMED_ID_PARAMS_BY_ROUTE[input.routeTemplate]
      : undefined;
  const trimmedQuery =
    input.routeTemplate !== undefined
      ? TRIMMED_ID_QUERY_BY_ROUTE[input.routeTemplate]
      : undefined;
  const trimmedBody =
    input.routeTemplate !== undefined
      ? TRIMMED_ID_BODY_BY_ROUTE[input.routeTemplate]
      : undefined;
  const trimmedBodyArrays =
    input.routeTemplate !== undefined
      ? TRIMMED_ID_BODY_ARRAY_BY_ROUTE[input.routeTemplate]
      : undefined;
  const trimmedNestedPaths =
    input.routeTemplate !== undefined
      ? TRIMMED_ID_BODY_NESTED_PATHS_BY_ROUTE[input.routeTemplate]
      : undefined;

  for (const [key, val] of Object.entries(mergedParams)) {
    if (key === 'itemType' && !itemTypeDisc) {
      itemTypeDisc = asTargetTypeDiscriminator(val);
    }
    if (key === 'targetType' && !targetTypeDisc) {
      targetTypeDisc = asTargetTypeDiscriminator(val);
    }
    if (key === 'intent' && !intentDisc) {
      intentDisc = asIntentDiscriminator(val);
    }
    if (NON_ID_ROUTE_PARAMS.has(key)) continue;
    const valid = validateRequestTargetId(val, Boolean(trimmedParams?.has(key)));
    if (valid) {
      const normalized = normalizeAuditTargetField(key, valid, normalizeUploadOpId);
      params[key] = normalized;
      pushUniqueId(out, seen, normalized);
    }
  }

  if (parsedUrl) {
    const seenQueryKeys = new Set<string>();
    for (const [key, val] of parsedUrl.searchParams.entries()) {
      const isFirstForKey = !seenQueryKeys.has(key);
      if (isFirstForKey) {
        seenQueryKeys.add(key);
        if (key === 'itemType' && !itemTypeDisc) {
          itemTypeDisc = asTargetTypeDiscriminator(val);
        }
        if (key === 'targetType' && !targetTypeDisc) {
          targetTypeDisc = asTargetTypeDiscriminator(val);
        }
        if (key === 'intent' && !intentDisc) {
          intentDisc = asIntentDiscriminator(val);
        }
      }
      if (!isTargetIdKey(key)) continue;
      const valid = validateRequestTargetId(val, Boolean(trimmedQuery?.has(key)));
      if (valid) {
        const normalized = normalizeAuditTargetField(key, valid, normalizeUploadOpId);
        if (isFirstForKey) query[key] = normalized;
        pushUniqueId(out, seen, normalized);
      }
    }
  }

  if (input.body !== undefined) {
    if (input.body && typeof input.body === 'object' && !Array.isArray(input.body)) {
      const top = input.body as Record<string, unknown>;
      if (!targetTypeDisc) targetTypeDisc = asTargetTypeDiscriminator(top.targetType);
      if (!itemTypeDisc) itemTypeDisc = asTargetTypeDiscriminator(top.itemType);
      if (!intentDisc) intentDisc = asIntentDiscriminator(top.intent);
      if (!conflictPolicyDisc) {
        conflictPolicyDisc = asConflictPolicyDiscriminator(top.conflictPolicy);
      }
    }
    const bodySeen = new Set<string>();
    collectBodyTargetIds(
      input.body,
      0,
      bodyTargetIds,
      bodySeen,
      bodyTargetFields,
      normalizeUploadOpId,
      trimmedBody,
      trimmedBodyArrays,
      trimmedNestedPaths
    );
    for (const id of bodyTargetIds) {
      pushUniqueId(out, seen, id);
    }
  }

  const discriminators: RequestTargetDiscriminators = {
    ...(targetTypeDisc ? { targetType: targetTypeDisc } : {}),
    ...(itemTypeDisc ? { itemType: itemTypeDisc } : {}),
    ...(intentDisc ? { intent: intentDisc } : {}),
    ...(conflictPolicyDisc ? { conflictPolicy: conflictPolicyDisc } : {}),
  };

  return {
    targetIds: out,
    context: {
      params,
      query,
      bodyTargetIds,
      bodyTargetFields,
      discriminators,
    },
  };
}

export function extractValidatedTargetIds(input: {
  params?: Record<string, string | undefined>;
  url?: string;
  routeTemplate?: string;
  body?: unknown;
}): string[] {
  return extractRequestTargetContext(input).targetIds;
}

export function emitSecurityOperationalLog(
  input: {
    event: SecurityOperationalEventName;
    routeTemplate?: string;
    method?: string;
    credentialKind?: string;
    reasonCode: string;
    correlationId?: string;
    count?: number;
  },
  sink?: SecurityOperationalLogSink
): Record<string, unknown> {
  const fields: Record<string, unknown> = {
    reasonCode: sanitizeDenialReasonCode(input.reasonCode, 'UNKNOWN'),
    count: typeof input.count === 'number' && Number.isFinite(input.count) ? input.count : 1,
  };
  if (input.routeTemplate) fields.routeTemplate = input.routeTemplate;
  if (input.method) fields.method = input.method.toUpperCase();
  if (input.credentialKind) fields.authKind = input.credentialKind;

  const entry = sanitizeStructuredLogEntry({
    level: 'warn',
    event: input.event,
    correlationId: input.correlationId,
    fields,
  });
  console.warn(JSON.stringify(entry));
  if (sink) {
    try {
      sink(entry);
    } catch {
      // Never break request flow if an external log sink throws.
    }
  }
  return entry;
}

// ---------------------------------------------------------------------------
// Complete Denial Operation Registry (1-to-1 with REQUEST_CONTRACTS: 180 routes)
// ---------------------------------------------------------------------------

const op = (
  action: string,
  operationKind: DenialOperationKind,
  targetType: string,
  hidden404Kind?: Hidden404Kind
): RouteDenialOperation =>
  hidden404Kind
    ? { action, operationKind, targetType, hidden404Kind }
    : { action, operationKind, targetType };

export const ROUTE_DENIAL_OPERATIONS: ReadonlyMap<string, RouteDenialOperation> = new Map<
  string,
  RouteDenialOperation
>([
  // Auth self-inquiry / ToS
  ['GET /api/auth/me', op('auth.read_denied', 'read', 'user')],
  ['GET /api/auth/tos', op('auth.read_denied', 'read', 'tenant')],
  ['GET /v1/oltp/auth/me', op('auth.read_denied', 'read', 'user')],
  ['POST /v1/oltp/authz/check', op('authz.read_denied', 'read', 'resource')],

  // Sync
  ['GET /api/sync/bootstrap', op('sync.read_denied', 'read', 'folder')],
  ['GET /api/sync/delta', op('sync.read_denied', 'read', 'folder')],
  ['POST /api/sync/ws-ticket', op('sync.write_denied', 'write', 'tenant')],
  ['GET /v1/oltp/sync/bootstrap', op('sync.read_denied', 'read', 'folder')],
  ['GET /v1/oltp/sync/delta', op('sync.read_denied', 'read', 'folder')],
  ['GET /v1/oltp/sync/files/:fileId/chunks', op('file.download_denied', 'read', 'file', 'file')],
  ['POST /v1/oltp/sync/uploads/init', op('file.upload_denied', 'write', 'folder', 'upload_init')],
  ['PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex', op('file.upload_denied', 'write', 'upload_session', 'upload_session')],
  ['POST /v1/oltp/sync/uploads/:sessionId/commit', op('file.upload_denied', 'write', 'upload_session', 'upload_session')],

  // Folders
  ['GET /api/folders/roots', op('folder.read_denied', 'read', 'folder')],
  ['GET /api/folders/trash', op('folder.read_denied', 'read', 'folder')],
  ['GET /api/folders/:folderId/breadcrumbs', op('folder.read_denied', 'read', 'folder', 'folder')],
  ['GET /api/folders/:folderId/children', op('folder.read_denied', 'read', 'folder', 'folder')],
  ['POST /api/folders', op('folder.write_denied', 'write', 'folder', 'folder')],
  ['PATCH /api/folders/:folderId', op('folder.write_denied', 'write', 'folder', 'folder')],
  ['POST /api/folders/:folderId/move', op('folder.move_denied', 'write', 'folder', 'folder_move')],
  ['DELETE /api/folders/:folderId', op('folder.delete_denied', 'write', 'folder', 'folder')],
  ['DELETE /api/folders/:folderId/purge', op('folder.delete_denied', 'write', 'folder', 'file_or_folder_deleted')],
  ['GET /v1/oltp/folders', op('folder.read_denied', 'read', 'folder')],
  ['POST /v1/oltp/folders', op('folder.write_denied', 'write', 'folder', 'folder')],
  ['POST /v1/oltp/folders/:id/move', op('folder.move_denied', 'write', 'folder', 'folder_move')],
  ['DELETE /v1/oltp/folders/:folderId/purge', op('folder.delete_denied', 'write', 'folder', 'file_or_folder_deleted')],

  // Files, uploads, downloads, versions
  ['POST /api/files/upload-init', op('file.upload_denied', 'write', 'folder', 'upload_init')],
  ['PUT /api/files/upload-put/:sessionId', op('file.upload_denied', 'write', 'upload_session', 'upload_session')],
  ['POST /api/files/upload-complete', op('file.upload_denied', 'write', 'upload_session', 'upload_session')],
  ['GET /api/upload-operations/:operationId', op('upload_operation.read_denied', 'read', 'upload_operation', 'upload_operation')],
  ['GET /v1/oltp/upload-operations/:operationId', op('upload_operation.read_denied', 'read', 'upload_operation', 'upload_operation')],
  ['GET /api/files/:fileId', op('file.read_denied', 'read', 'file', 'file')],
  ['PATCH /api/files/:fileId', op('file.write_denied', 'write', 'file', 'file')],
  ['DELETE /api/files/:fileId', op('file.delete_denied', 'write', 'file', 'file')],
  ['GET /api/files/:fileId/content-url', op('file.download_denied', 'read', 'file', 'file')],
  ['GET /api/files/:fileId/content', op('file.download_denied', 'read', 'file', 'file')],
  ['GET /api/files/:fileId/classification-status', op('ai.read_denied', 'read', 'file', 'file')],
  ['GET /api/files/:fileId/versions', op('file.read_denied', 'read', 'file', 'file')],
  ['GET /api/files/:fileId/versions/:versionId/content-url', op('file.download_denied', 'read', 'file', 'file_version')],
  ['GET /api/files/:fileId/versions/:versionId/content', op('file.download_denied', 'read', 'file', 'file_version')],
  ['GET /api/files/:fileId/versions/:versionId/restore-preview', op('file.read_denied', 'read', 'file', 'file_version')],
  ['POST /api/files/:fileId/versions/:versionId/restore', op('file.write_denied', 'write', 'file', 'file_version')],
  ['POST /api/files/:fileId/versions/prune', op('file.delete_denied', 'write', 'file', 'file_version_prune')],
  ['GET /v1/oltp/files/search', op('file.read_denied', 'read', 'file')],
  ['GET /v1/oltp/files/:fileId/governance', op('file.read_denied', 'read', 'file', 'file')],
  ['DELETE /v1/oltp/files/:fileId/purge', op('file.delete_denied', 'write', 'file', 'file_or_folder_deleted')],
  ['GET /v1/oltp/files/:fileId/classification-status', op('ai.read_denied', 'read', 'file', 'file')],
  ['POST /v1/oltp/files/:fileId/ai-classify', op('ai.write_denied', 'write', 'file', 'file')],
  ['PATCH /v1/oltp/files/:fileId/classification', op('file.write_denied', 'write', 'file', 'file')],
  ['GET /v1/oltp/files/:fileId/versions', op('file.read_denied', 'read', 'file', 'file')],
  ['GET /v1/oltp/files/:fileId/versions/:versionId', op('file.read_denied', 'read', 'file', 'file_version')],
  ['GET /v1/oltp/files/:fileId/versions/:versionId/restore-preview', op('file.read_denied', 'read', 'file', 'file_version')],
  ['POST /v1/oltp/files/:fileId/versions/:versionId/restore', op('file.write_denied', 'write', 'file', 'file_version')],
  ['POST /v1/oltp/files/:fileId/versions/prune', op('file.delete_denied', 'write', 'file', 'file_version_prune')],
  ['POST /v1/oltp/files/:fileId/delivery-ticket', op('file.download_denied', 'read', 'file', 'file')],

  // Trash
  ['POST /api/trash/restore-preview', op('file.read_denied', 'read', 'trash', 'trash_restore')],
  ['POST /api/trash/restore', op('file.write_denied', 'write', 'trash', 'trash_restore')],
  ['POST /api/trash/bulk-purge', op('file.delete_denied', 'write', 'trash', 'trash_bulk_purge')],
  ['GET /api/trash/purge-jobs/:jobId', op('governance.read_denied', 'read', 'purge_job', 'purge_job')],
  ['POST /v1/oltp/trash/restore-preview', op('file.read_denied', 'read', 'trash', 'trash_restore')],
  ['POST /v1/oltp/trash/restore', op('file.write_denied', 'write', 'trash', 'trash_restore')],
  ['POST /v1/oltp/trash/bulk-purge', op('file.delete_denied', 'write', 'trash', 'trash_bulk_purge')],
  ['GET /v1/oltp/trash/purge-jobs/:jobId', op('governance.read_denied', 'read', 'purge_job', 'purge_job')],

  // Search & UI helpers
  ['GET /api/search', op('file.read_denied', 'read', 'file')],
  ['GET /api/shared-items', op('file.read_denied', 'read', 'file')],
  ['GET /api/favorites', op('file.read_denied', 'read', 'file')],
  ['GET /api/collections', op('folder.read_denied', 'read', 'folder')],
  ['POST /api/recents/touch', op('file.write_denied', 'write', 'file')],
  ['GET /api/notifications', op('notification.read_denied', 'read', 'user')],
  ['GET /api/notifications/unread-count', op('notification.read_denied', 'read', 'user')],
  ['GET /api/principals/search', op('permission.read_denied', 'read', 'principal')],

  // Permissions / Sharing
  ['GET /api/permissions', op('permission.read_denied', 'read', 'permission', 'permission_query')],
  ['POST /api/permissions', op('permission.share_denied', 'write', 'permission', 'permission_create')],
  ['PATCH /api/permissions/:permissionId', op('permission.share_denied', 'write', 'permission', 'permission_id')],
  ['DELETE /api/permissions/:permissionId', op('permission.delete_denied', 'write', 'permission', 'permission_delete_id')],
  ['GET /api/admin/external-share-grants', op('governance.read_denied', 'read', 'share_grant')],
  ['POST /api/share-grants/:grantId/revoke', op('permission.delete_denied', 'write', 'share_grant', 'share_grant')],
  ['GET /api/admin/external-share-expiry', op('governance.read_denied', 'read', 'tenant_policy')],
  ['POST /api/admin/external-share-expiry/preview', op('governance.read_denied', 'read', 'tenant_policy')],
  ['PATCH /api/admin/external-share-expiry', op('governance.write_denied', 'write', 'tenant_policy')],

  // Timeline & comments
  ['GET /api/items/:itemType/:itemId/timeline', op('timeline.read_denied', 'read', 'timeline', 'timeline_item')],
  ['POST /api/items/:itemType/:itemId/timeline/comments', op('timeline.write_denied', 'write', 'timeline', 'timeline_item')],
  ['GET /api/items/:itemType/:itemId/timeline/submissions/:submissionId', op('timeline.read_denied', 'read', 'timeline', 'timeline_item')],
  ['PATCH /api/comments/:commentId', op('timeline.write_denied', 'write', 'comment', 'timeline_comment')],
  ['DELETE /api/comments/:commentId', op('timeline.delete_denied', 'write', 'comment', 'timeline_comment')],
  ['GET /v1/oltp/timeline', op('timeline.read_denied', 'read', 'timeline', 'timeline_item')],
  ['POST /v1/oltp/timeline/comments', op('timeline.write_denied', 'write', 'timeline', 'timeline_item')],
  ['GET /v1/oltp/timeline/submissions/:submissionId', op('timeline.read_denied', 'read', 'timeline', 'timeline_item')],
  ['PATCH /v1/oltp/timeline/comments/:entryId', op('timeline.write_denied', 'write', 'comment', 'timeline_comment')],
  ['DELETE /v1/oltp/timeline/comments/:entryId', op('timeline.delete_denied', 'write', 'comment', 'timeline_comment')],

  // Notes & attachments
  ['POST /api/notes', op('note.write_denied', 'write', 'folder', 'note_create')],
  ['GET /api/notes/:fileId', op('note.read_denied', 'read', 'file', 'note')],
  ['PUT /api/notes/:fileId', op('note.write_denied', 'write', 'file', 'note')],
  ['DELETE /api/notes/:fileId', op('note.delete_denied', 'write', 'file', 'note')],
  ['GET /api/notes/:fileId/versions', op('note.read_denied', 'read', 'file', 'note')],
  ['POST /api/notes/:fileId/versions/:versionNum/restore', op('note.write_denied', 'write', 'file', 'note')],
  ['POST /api/notes/:fileId/attachments', op('note.write_denied', 'write', 'file', 'note')],
  ['GET /api/notes/:fileId/attachments/:attachmentId', op('note.read_denied', 'read', 'file', 'note_attachment')],
  ['POST /v1/oltp/notes', op('note.write_denied', 'write', 'folder', 'note_create')],
  ['GET /v1/oltp/notes/:fileId', op('note.read_denied', 'read', 'file', 'note')],
  ['PUT /v1/oltp/notes/:fileId', op('note.write_denied', 'write', 'file', 'note')],
  ['DELETE /v1/oltp/notes/:fileId', op('note.delete_denied', 'write', 'file', 'note')],
  ['GET /v1/oltp/notes/:fileId/versions', op('note.read_denied', 'read', 'file', 'note')],
  ['POST /v1/oltp/notes/:fileId/versions/:versionNum/restore', op('note.write_denied', 'write', 'file', 'note')],
  ['POST /v1/oltp/notes/:fileId/attachments', op('note.write_denied', 'write', 'file', 'note')],
  ['GET /v1/oltp/notes/:fileId/attachments/:attachmentId', op('note.read_denied', 'read', 'file', 'note_attachment')],

  // Folder AI policies
  ['GET /api/admin/folder-ai-policies', op('ai.read_denied', 'read', 'folder_ai_policy')],
  ['GET /api/admin/folder-ai-policies/:folderId', op('ai.read_denied', 'read', 'folder_ai_policy', 'folder')],
  ['PUT /api/admin/folder-ai-policies/:folderId', op('ai.write_denied', 'write', 'folder_ai_policy', 'folder')],
  ['DELETE /api/admin/folder-ai-policies/:folderId', op('ai.delete_denied', 'write', 'folder_ai_policy', 'folder')],
  ['POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs', op('ai.write_denied', 'write', 'folder_ai_policy', 'folder')],
  ['GET /v1/oltp/governance/folder-ai-policies', op('ai.read_denied', 'read', 'folder_ai_policy')],
  ['GET /v1/oltp/governance/folder-ai-policies/:folderId', op('ai.read_denied', 'read', 'folder_ai_policy', 'folder')],
  ['PUT /v1/oltp/governance/folder-ai-policies/:folderId', op('ai.write_denied', 'write', 'folder_ai_policy', 'folder')],
  ['DELETE /v1/oltp/governance/folder-ai-policies/:folderId', op('ai.delete_denied', 'write', 'folder_ai_policy', 'folder')],
  ['POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs', op('ai.write_denied', 'write', 'folder_ai_policy', 'folder')],
  ['POST /v1/oltp/ai/suggestions/:suggestionId/decide', op('ai.write_denied', 'write', 'ai_suggestion')],

  // Governance & workflows
  ['GET /api/governance/rules', op('governance.read_denied', 'read', 'governance_rule')],
  ['POST /api/governance/rules', op('governance.write_denied', 'write', 'governance_rule')],
  ['GET /api/governance/workflows', op('governance.read_denied', 'read', 'governance_workflow')],
  ['POST /api/governance/workflows', op('governance.write_denied', 'write', 'governance_workflow')],
  ['POST /api/governance/events', op('governance.write_denied', 'write', 'governance_event')],
  ['GET /api/governance/operations/:operationId', op('governance.read_denied', 'read', 'governance_operation', 'governance_op')],
  ['POST /api/governance/operations/:operationId/cancel', op('governance.write_denied', 'write', 'governance_operation', 'governance_op')],
  ['GET /api/governance/approvals', op('governance.read_denied', 'read', 'governance_approval')],
  ['POST /api/governance/approvals/:requestId/decide', op('governance.write_denied', 'write', 'governance_approval', 'governance_approval')],
  ['GET /api/governance/retention-guarantees', op('governance.read_denied', 'read', 'retention_policy')],
  ['POST /api/governance/version-retentions/backfill', op('governance.write_denied', 'write', 'version_retention')],
  ['GET /v1/oltp/governance/tenant-policy', op('governance.read_denied', 'read', 'tenant_policy')],
  ['GET /v1/oltp/governance/tenant-policy/external-share-expiry', op('governance.read_denied', 'read', 'tenant_policy')],
  ['POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview', op('governance.read_denied', 'read', 'tenant_policy')],
  ['PATCH /v1/oltp/governance/tenant-policy/external-share-expiry', op('governance.write_denied', 'write', 'tenant_policy')],
  ['POST /v1/oltp/governance/share-grants/:grantId/revoke', op('permission.delete_denied', 'write', 'share_grant', 'share_grant')],
  ['PATCH /v1/oltp/governance/tenant-policy', op('governance.write_denied', 'write', 'tenant_policy')],
  ['GET /v1/oltp/governance/dlp-rules/:ruleId', op('governance.read_denied', 'read', 'dlp_rule', 'dlp_rule')],
  ['PATCH /v1/oltp/governance/dlp-rules/:ruleId', op('governance.write_denied', 'write', 'dlp_rule', 'dlp_rule')],
  ['POST /v1/oltp/governance/rules', op('governance.write_denied', 'write', 'governance_rule')],
  ['POST /v1/oltp/governance/workflows', op('governance.write_denied', 'write', 'governance_workflow')],
  ['POST /v1/oltp/governance/events', op('governance.write_denied', 'write', 'governance_event')],
  ['GET /v1/oltp/governance/operations/:operationId', op('governance.read_denied', 'read', 'governance_operation', 'governance_op')],
  ['POST /v1/oltp/governance/operations/:operationId/cancel', op('governance.write_denied', 'write', 'governance_operation', 'governance_op')],
  ['GET /v1/oltp/governance/approvals', op('governance.read_denied', 'read', 'governance_approval')],
  ['POST /v1/oltp/governance/approvals/:requestId/decide', op('governance.write_denied', 'write', 'governance_approval', 'governance_approval')],
  ['GET /v1/oltp/governance/legal-holds', op('governance.read_denied', 'read', 'legal_hold')],
  ['POST /v1/oltp/governance/legal-holds', op('governance.write_denied', 'write', 'legal_hold')],
  ['POST /v1/oltp/governance/legal-holds/:holdId/release', op('governance.write_denied', 'write', 'legal_hold')],
  ['GET /v1/oltp/governance/retention-policies', op('governance.read_denied', 'read', 'retention_policy')],
  ['POST /v1/oltp/governance/retention-policies', op('governance.write_denied', 'write', 'retention_policy')],
  ['PATCH /v1/oltp/governance/retention-policies/:policyId', op('governance.write_denied', 'write', 'retention_policy')],
  ['DELETE /v1/oltp/governance/retention-policies/:policyId', op('governance.delete_denied', 'write', 'retention_policy')],
  ['GET /v1/oltp/governance/retention-guarantees', op('governance.read_denied', 'read', 'retention_policy')],
  ['POST /v1/oltp/governance/version-retentions/backfill', op('governance.write_denied', 'write', 'version_retention')],
  ['POST /v1/oltp/governance/trash-purge/run', op('governance.delete_denied', 'write', 'trash')],

  // API tokens
  ['GET /api/api-tokens', op('api_token.read_denied', 'read', 'api_token')],
  ['GET /api/api-tokens/:tokenId', op('api_token.read_denied', 'read', 'api_token', 'api_token')],
  ['POST /api/api-tokens', op('api_token.write_denied', 'write', 'api_token')],
  ['POST /api/api-tokens/:tokenId/rotate', op('api_token.write_denied', 'write', 'api_token', 'api_token')],
  ['DELETE /api/api-tokens/:tokenId', op('api_token.delete_denied', 'write', 'api_token', 'api_token')],
  ['GET /v1/oltp/api-tokens', op('api_token.read_denied', 'read', 'api_token')],
  ['GET /v1/oltp/api-tokens/:tokenId', op('api_token.read_denied', 'read', 'api_token', 'api_token')],
  ['POST /v1/oltp/api-tokens', op('api_token.write_denied', 'write', 'api_token')],
  ['POST /v1/oltp/api-tokens/:tokenId/rotate', op('api_token.write_denied', 'write', 'api_token', 'api_token')],
  ['DELETE /v1/oltp/api-tokens/:tokenId', op('api_token.delete_denied', 'write', 'api_token', 'api_token')],

  // SCIM tokens
  ['GET /api/admin/scim-tokens', op('scim_token.read_denied', 'read', 'scim_token')],
  ['POST /api/admin/scim-tokens', op('scim_token.write_denied', 'write', 'scim_token')],
  ['POST /api/admin/scim-tokens/:tokenId/rotate', op('scim_token.write_denied', 'write', 'scim_token', 'scim_token')],
  ['POST /api/admin/scim-tokens/:tokenId/revoke', op('scim_token.delete_denied', 'write', 'scim_token', 'scim_token')],
  ['GET /v1/oltp/admin/scim-tokens', op('scim_token.read_denied', 'read', 'scim_token')],
  ['POST /v1/oltp/admin/scim-tokens', op('scim_token.write_denied', 'write', 'scim_token')],
  ['POST /v1/oltp/admin/scim-tokens/:tokenId/rotate', op('scim_token.write_denied', 'write', 'scim_token', 'scim_token')],
  ['DELETE /v1/oltp/admin/scim-tokens/:tokenId', op('scim_token.delete_denied', 'write', 'scim_token', 'scim_token')],

  // Storage, audit, ops, MCP, internal
  ['GET /v1/oltp/storage/stats', op('storage.read_denied', 'read', 'storage')],
  ['POST /v1/oltp/storage/stats/reconcile', op('storage.write_denied', 'write', 'storage')],
  ['GET /v1/oltp/storage/duplicates', op('storage.read_denied', 'read', 'storage')],
  ['POST /v1/oltp/storage/gc/run', op('storage.write_denied', 'write', 'storage')],
  ['GET /v1/oltp/audit/events', op('audit.read_denied', 'read', 'audit')],
  ['POST /v1/oltp/audit/viewer-token', op('audit.read_denied', 'read', 'audit')],
  ['GET /v1/oltp/audit/backlog', op('audit.read_denied', 'read', 'audit')],
  ['GET /v1/oltp/ops/health', op('ops.read_denied', 'read', 'tenant')],
  ['POST /v1/oltp/mcp/audit-and-verify', op('mcp.read_denied', 'read', 'mcp')],
  ['POST /v1/oltp/internal/delivery/reauthorize', op('delivery.reauthz.denied', 'read', 'file')],
]);

export function resolveRouteDenialOperation(
  method: string,
  routeTemplate: string
): RouteDenialOperation {
  const key = `${method.toUpperCase()} ${routeTemplate}`;
  const matched = ROUTE_DENIAL_OPERATIONS.get(key);
  if (matched) return matched;
  const upper = method.toUpperCase();
  const isRead = upper === 'GET' || upper === 'HEAD';
  return {
    action: isRead ? 'resource.read_denied' : 'resource.write_denied',
    operationKind: isRead ? 'read' : 'write',
    targetType: 'resource',
  };
}
