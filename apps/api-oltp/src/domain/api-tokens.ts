import type { Capability } from './capabilities.js';
import { DEFAULT_DELIVERY_TICKET_TTL_SECONDS, MAX_DELIVERY_TICKET_TTL_SECONDS } from './data-plane-ticket.js';
import { generateRandomToken, sha256Hex } from './oidc.js';

export const API_TOKEN_PREFIX = 'fls_';
export const MAX_API_TOKEN_NAME_LENGTH = 120;
export const MAX_API_TOKEN_PURPOSE_LENGTH = 500;
export const MAX_API_TOKEN_FOLDER_IDS = 100;
export const MIN_API_TOKEN_EXPIRES_IN_DAYS = 1;
export const MAX_API_TOKEN_EXPIRES_IN_DAYS = 365;

export const API_TOKEN_SCOPES = [
  'folders:read',
  'files:metadata:read',
  'files:versions:read',
  'files:content:read',
  'files:create',
  'files:version:create',
  'search:read',
] as const;

export type ApiTokenScope = (typeof API_TOKEN_SCOPES)[number];

const API_TOKEN_SCOPE_SET = new Set<string>(API_TOKEN_SCOPES);

/**
 * Required issuer capability on every target folder when minting a token.
 */
export const API_TOKEN_SCOPE_REQUIRED_CAPABILITY: Readonly<Record<ApiTokenScope, Capability>> = {
  'folders:read': 'folder.list',
  'files:metadata:read': 'item.preview',
  'files:versions:read': 'item.preview',
  'files:content:read': 'item.download',
  'files:create': 'item.upload_new',
  'files:version:create': 'item.upload_version',
  'search:read': 'folder.list',
};

/**
 * Minimum capability set each scope is allowed to exercise at runtime.
 * Capabilities outside this union (sharing, deleting, restoring, ACL management,
 * move/rename/classification/lock/admin) are NEVER exercisable via API tokens,
 * even if the issuing principal is later promoted to `owner` or `sys_admin`.
 */
export const API_TOKEN_SCOPE_ALLOWED_CAPABILITIES: Readonly<Record<ApiTokenScope, readonly Capability[]>> = {
  'folders:read': ['folder.list', 'folder.traverse'],
  'files:metadata:read': ['item.preview'],
  'files:versions:read': ['item.preview'],
  'files:content:read': ['item.download', 'item.preview'],
  'files:create': ['item.upload_new'],
  'files:version:create': ['item.upload_version'],
  'search:read': ['folder.list', 'item.preview'],
};

/**
 * Documentation and migration mapping for legacy Edge token scopes.
 * Runtime auto-expansion is strictly prohibited to avoid silent privilege escalation.
 */
export const LEGACY_SCOPE_MIGRATION_MAP: Readonly<Record<string, readonly ApiTokenScope[]>> = {
  'files:read': ['files:metadata:read', 'files:versions:read'],
  'files:write': ['files:create', 'files:version:create'],
  'folders:write': [],
};

export interface ApiTokenContext {
  readonly id: string;
  readonly tokenPrefix: string;
  readonly scopes: readonly ApiTokenScope[];
  readonly folderIds: readonly string[];
  readonly includeSubfolders: boolean;
  readonly expiresAt: string;
}

export interface ApiTokenRouteRule {
  readonly method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  readonly routeTemplate: string;
  readonly pattern: RegExp;
  /** Empty array means any active API token is allowed (self-inspection / authz probe). */
  readonly anyOf: readonly ApiTokenScope[];
}

export interface ApiTokenRouteRequirement {
  readonly routeTemplate: string;
  readonly anyOf: readonly ApiTokenScope[];
}

/**
 * Explicit allow-list route matrix for API token authentication (default deny).
 * Any route NOT matching an entry here returns `403 TOKEN_OPERATION_NOT_ALLOWED`.
 */
export const API_TOKEN_ROUTE_SCOPE_MATRIX: readonly ApiTokenRouteRule[] = [
  // Self-inspection / effective-permission contract probe
  { method: 'GET', routeTemplate: '/v1/oltp/auth/me', pattern: /^\/v1\/oltp\/auth\/me$/, anyOf: [] },
  { method: 'GET', routeTemplate: '/api/auth/me', pattern: /^\/api\/auth\/me$/, anyOf: [] },
  { method: 'POST', routeTemplate: '/v1/oltp/authz/check', pattern: /^\/v1\/oltp\/authz\/check$/, anyOf: [] },

  // Folder listing & navigation
  { method: 'GET', routeTemplate: '/v1/oltp/folders', pattern: /^\/v1\/oltp\/folders$/, anyOf: ['folders:read'] },
  { method: 'GET', routeTemplate: '/api/folders/roots', pattern: /^\/api\/folders\/roots$/, anyOf: ['folders:read'] },
  {
    method: 'GET',
    routeTemplate: '/api/folders/:folderId/children',
    pattern: /^\/api\/folders\/[^/]+\/children$/,
    anyOf: ['folders:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/folders/:folderId/breadcrumbs',
    pattern: /^\/api\/folders\/[^/]+\/breadcrumbs$/,
    anyOf: ['folders:read'],
  },

  // Search
  { method: 'GET', routeTemplate: '/v1/oltp/files/search', pattern: /^\/v1\/oltp\/files\/search$/, anyOf: ['search:read'] },
  { method: 'GET', routeTemplate: '/api/search', pattern: /^\/api\/search$/, anyOf: ['search:read'] },

  // Read-only MCP final freshness verification & durable pre-delivery audit
  {
    method: 'POST',
    routeTemplate: '/v1/oltp/mcp/audit-and-verify',
    pattern: /^\/v1\/oltp\/mcp\/audit-and-verify$/,
    anyOf: ['files:versions:read', 'search:read'],
  },

  // File metadata
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId',
    pattern: /^\/api\/files\/(?!upload-init$|upload-put$|upload-complete$)[^/]+$/,
    anyOf: ['files:metadata:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/files/:fileId/governance',
    pattern: /^\/v1\/oltp\/files\/[^/]+\/governance$/,
    anyOf: ['files:metadata:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/files/:fileId/classification-status',
    pattern: /^\/v1\/oltp\/files\/[^/]+\/classification-status$/,
    anyOf: ['files:metadata:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/classification-status',
    pattern: /^\/api\/files\/[^/]+\/classification-status$/,
    anyOf: ['files:metadata:read'],
  },

  // File versions listing & single-version metadata lookup
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/files/:fileId/versions',
    pattern: /^\/v1\/oltp\/files\/[^/]+\/versions$/,
    anyOf: ['files:versions:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/files/:fileId/versions/:versionId',
    pattern: /^\/v1\/oltp\/files\/[^/]+\/versions\/[^/]+$/,
    anyOf: ['files:versions:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/versions',
    pattern: /^\/api\/files\/[^/]+\/versions$/,
    anyOf: ['files:versions:read'],
  },

  // Content read / delivery ticket
  {
    method: 'POST',
    routeTemplate: '/v1/oltp/files/:fileId/delivery-ticket',
    pattern: /^\/v1\/oltp\/files\/[^/]+\/delivery-ticket$/,
    anyOf: ['files:content:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/content-url',
    pattern: /^\/api\/files\/[^/]+\/content-url$/,
    anyOf: ['files:content:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/content',
    pattern: /^\/api\/files\/[^/]+\/content$/,
    anyOf: ['files:content:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/versions/:versionId/content-url',
    pattern: /^\/api\/files\/[^/]+\/versions\/[^/]+\/content-url$/,
    anyOf: ['files:content:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/files/:fileId/versions/:versionId/content',
    pattern: /^\/api\/files\/[^/]+\/versions\/[^/]+\/content$/,
    anyOf: ['files:content:read'],
  },
  {
    method: 'GET',
    routeTemplate: '/api/upload-operations/:operationId',
    pattern: /^\/api\/upload-operations\/[^/]+$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/upload-operations/:operationId',
    pattern: /^\/v1\/oltp\/upload-operations\/[^/]+$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'GET',
    routeTemplate: '/v1/oltp/sync/files/:fileId/chunks',
    pattern: /^\/v1\/oltp\/sync\/files\/[^/]+\/chunks$/,
    anyOf: ['files:content:read'],
  },

  // Upload create / new version (handlers further distinguish `files:create` vs `files:version:create`)
  {
    method: 'POST',
    routeTemplate: '/api/files/upload-init',
    pattern: /^\/api\/files\/upload-init$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'PUT',
    routeTemplate: '/api/files/upload-put/:sessionId',
    pattern: /^\/api\/files\/upload-put\/[^/]+$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'POST',
    routeTemplate: '/api/files/upload-complete',
    pattern: /^\/api\/files\/upload-complete$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'POST',
    routeTemplate: '/v1/oltp/sync/uploads/init',
    pattern: /^\/v1\/oltp\/sync\/uploads\/init$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'PUT',
    routeTemplate: '/v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex',
    pattern: /^\/v1\/oltp\/sync\/uploads\/[^/]+\/chunks\/[^/]+$/,
    anyOf: ['files:create', 'files:version:create'],
  },
  {
    method: 'POST',
    routeTemplate: '/v1/oltp/sync/uploads/:sessionId/commit',
    pattern: /^\/v1\/oltp\/sync\/uploads\/[^/]+\/commit$/,
    anyOf: ['files:create', 'files:version:create'],
  },
];

export function resolveApiTokenRouteRequirement(
  method: string,
  rawPath: string
): ApiTokenRouteRequirement | null {
  const upperMethod = method.toUpperCase();
  const pathOnly = rawPath.split('?', 1)[0] ?? rawPath;
  for (const rule of API_TOKEN_ROUTE_SCOPE_MATRIX) {
    if (rule.method === upperMethod && rule.pattern.test(pathOnly)) {
      return { routeTemplate: rule.routeTemplate, anyOf: rule.anyOf };
    }
  }
  return null;
}

export function tokenHasAnyScope(
  tokenScopes: readonly ApiTokenScope[],
  anyOf: readonly ApiTokenScope[]
): boolean {
  if (anyOf.length === 0) return true;
  const held = new Set<string>(tokenScopes);
  return anyOf.some((scope) => held.has(scope));
}

export function tokenHasScope(
  tokenScopes: readonly ApiTokenScope[],
  required: ApiTokenScope
): boolean {
  return tokenScopes.includes(required);
}

export function intersectCapabilitiesWithTokenScopes(
  userCapabilities: readonly Capability[],
  tokenScopes: readonly ApiTokenScope[]
): Capability[] {
  const allowedByToken = new Set<Capability>();
  for (const scope of tokenScopes) {
    const caps = API_TOKEN_SCOPE_ALLOWED_CAPABILITIES[scope];
    if (!caps) continue;
    for (const cap of caps) {
      allowedByToken.add(cap);
    }
  }
  return userCapabilities.filter((cap) => allowedByToken.has(cap));
}

const API_TOKEN_BEARER_RE = /^Bearer\s+(fls_[A-Za-z0-9_-]{16,})$/i;

export function extractApiTokenFromAuthHeader(authHeader: string | undefined | null): string | null {
  if (!authHeader) return null;
  const trimmed = authHeader.trim();
  const match = API_TOKEN_BEARER_RE.exec(trimmed);
  if (!match || !match[1]) return null;
  // Enforce exact lowercase `fls_` prefix on the credential itself.
  return match[1].startsWith(API_TOKEN_PREFIX) ? match[1] : null;
}

export function isApiTokenBearerAttempt(authHeader: string | undefined | null): boolean {
  if (!authHeader) return false;
  return /^Bearer\s+fls_/i.test(authHeader.trim());
}

export async function mintRawApiToken(): Promise<{
  rawToken: string;
  tokenPrefix: string;
  tokenHash: string;
}> {
  const rawToken = `${API_TOKEN_PREFIX}${generateRandomToken(32)}`;
  const tokenPrefix = rawToken.slice(0, 12);
  const tokenHash = await sha256Hex(rawToken);
  return { rawToken, tokenPrefix, tokenHash };
}

export function isValidApiTokenScope(value: unknown): value is ApiTokenScope {
  return typeof value === 'string' && API_TOKEN_SCOPE_SET.has(value);
}

export function parseStoredApiTokenScopes(raw: readonly string[] | string | null | undefined): ApiTokenScope[] {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : [];
  const unique = new Set<ApiTokenScope>();
  for (const item of items) {
    if (isValidApiTokenScope(item)) {
      unique.add(item);
    }
  }
  return [...unique];
}

const ALLOWED_CREATE_KEYS = new Set([
  'name',
  'purpose',
  'scopes',
  'folderIds',
  'includeSubfolders',
  'expiresInDays',
]);

export interface ValidatedCreateApiTokenInput {
  name: string;
  purpose: string;
  scopes: ApiTokenScope[];
  folderIds: string[];
  includeSubfolders: boolean;
  expiresInDays: number;
}

export type CreateApiTokenValidationResult =
  | { ok: true; value: ValidatedCreateApiTokenInput }
  | { ok: false; code: string; message: string };

export function validateCreateApiTokenInput(raw: unknown): CreateApiTokenValidationResult {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'INVALID_BODY', message: 'JSON object body is required' };
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_CREATE_KEYS.has(key)) {
      return {
        ok: false,
        code: 'UNKNOWN_FIELD',
        message: `Unknown field in API token request: ${key}`,
      };
    }
  }

  if (typeof obj.name !== 'string') {
    return { ok: false, code: 'INVALID_TOKEN_NAME', message: 'name must be a non-empty string' };
  }
  const name = obj.name.trim();
  if (!name || name.length > MAX_API_TOKEN_NAME_LENGTH) {
    return {
      ok: false,
      code: 'INVALID_TOKEN_NAME',
      message: `name must be 1..${MAX_API_TOKEN_NAME_LENGTH} characters`,
    };
  }

  let purpose = '';
  if (obj.purpose !== undefined && obj.purpose !== null) {
    if (typeof obj.purpose !== 'string') {
      return { ok: false, code: 'INVALID_TOKEN_PURPOSE', message: 'purpose must be a string' };
    }
    purpose = obj.purpose.trim();
    if (purpose.length > MAX_API_TOKEN_PURPOSE_LENGTH) {
      return {
        ok: false,
        code: 'INVALID_TOKEN_PURPOSE',
        message: `purpose must be at most ${MAX_API_TOKEN_PURPOSE_LENGTH} characters`,
      };
    }
  }

  if (!Array.isArray(obj.scopes) || obj.scopes.length === 0) {
    return {
      ok: false,
      code: 'INVALID_TOKEN_SCOPES',
      message: 'scopes must be a non-empty array of supported API token scopes',
    };
  }
  const uniqueScopes = new Set<ApiTokenScope>();
  for (const item of obj.scopes) {
    if (typeof item === 'string' && Object.prototype.hasOwnProperty.call(LEGACY_SCOPE_MIGRATION_MAP, item)) {
      const replacement = LEGACY_SCOPE_MIGRATION_MAP[item] ?? [];
      const guidance =
        replacement.length > 0
          ? `reissue using explicit scopes: ${replacement.join(', ')}`
          : 'this legacy scope is not permitted for machine tokens';
      return {
        ok: false,
        code: 'LEGACY_SCOPE_NOT_ALLOWED',
        message: `Legacy scope "${item}" is not allowed (${guidance})`,
      };
    }
    if (!isValidApiTokenScope(item)) {
      return {
        ok: false,
        code: 'INVALID_TOKEN_SCOPES',
        message: `Unsupported scope: ${String(item)}`,
      };
    }
    uniqueScopes.add(item);
  }

  if (!Array.isArray(obj.folderIds) || obj.folderIds.length === 0) {
    return {
      ok: false,
      code: 'INVALID_FOLDER_IDS',
      message: 'folderIds must be a non-empty array (empty scope is never treated as all folders)',
    };
  }
  const uniqueFolderIds = new Set<string>();
  for (const rawId of obj.folderIds) {
    if (typeof rawId !== 'string') {
      return { ok: false, code: 'INVALID_FOLDER_IDS', message: 'Each folderId must be a string' };
    }
    const id = rawId.trim();
    if (!id || id.length > 128) {
      return {
        ok: false,
        code: 'INVALID_FOLDER_IDS',
        message: 'Each folderId must be 1..128 characters',
      };
    }
    uniqueFolderIds.add(id);
  }
  if (uniqueFolderIds.size > MAX_API_TOKEN_FOLDER_IDS) {
    return {
      ok: false,
      code: 'INVALID_FOLDER_IDS',
      message: `folderIds must contain at most ${MAX_API_TOKEN_FOLDER_IDS} unique folders`,
    };
  }

  let includeSubfolders = false;
  if (obj.includeSubfolders !== undefined) {
    if (typeof obj.includeSubfolders !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_INCLUDE_SUBFOLDERS',
        message: 'includeSubfolders must be a boolean',
      };
    }
    includeSubfolders = obj.includeSubfolders;
  }

  if (
    typeof obj.expiresInDays !== 'number' ||
    !Number.isInteger(obj.expiresInDays) ||
    obj.expiresInDays < MIN_API_TOKEN_EXPIRES_IN_DAYS ||
    obj.expiresInDays > MAX_API_TOKEN_EXPIRES_IN_DAYS
  ) {
    return {
      ok: false,
      code: 'INVALID_EXPIRES_IN_DAYS',
      message: `expiresInDays must be an integer between ${MIN_API_TOKEN_EXPIRES_IN_DAYS} and ${MAX_API_TOKEN_EXPIRES_IN_DAYS}`,
    };
  }

  return {
    ok: true,
    value: {
      name,
      purpose,
      scopes: [...uniqueScopes],
      folderIds: [...uniqueFolderIds],
      includeSubfolders,
      expiresInDays: obj.expiresInDays,
    },
  };
}

export interface ApiTokenPermissionSummary {
  readonly operations: readonly ApiTokenScope[];
  readonly folderCount: number;
  readonly includeSubfolders: boolean;
  readonly expiresAt: string;
  readonly defaultDeliveryTicketTtlSeconds: number;
  readonly maxDeliveryTicketTtlSeconds: number;
  readonly immediateRevocationAppliesTo: readonly string[];
  readonly excludedOperations: readonly string[];
}

export function formatApiTokenPermissionSummary(input: {
  scopes: readonly ApiTokenScope[];
  folderIds: readonly string[];
  includeSubfolders: boolean;
  expiresAt: string;
}): ApiTokenPermissionSummary {
  return {
    operations: [...input.scopes],
    folderCount: input.folderIds.length,
    includeSubfolders: input.includeSubfolders,
    expiresAt: input.expiresAt,
    defaultDeliveryTicketTtlSeconds: DEFAULT_DELIVERY_TICKET_TTL_SECONDS,
    maxDeliveryTicketTtlSeconds: MAX_DELIVERY_TICKET_TTL_SECONDS,
    immediateRevocationAppliesTo: [
      'all_api_requests',
      'upload_commit_and_chunk_put',
      'new_content_url_and_delivery_ticket_issuance',
      'data_plane_gateway_reauthorize',
    ],
    excludedOperations: [
      'share_links',
      'delete_or_purge',
      'restore',
      'acl_management',
      'move_or_rename',
      'classification_change',
      'admin_and_governance',
      'api_token_management',
    ],
  };
}
