import type { FilesMcpConfig } from './config.js';
import {
  ALLOWED_CLASSIFICATIONS,
  ALLOWED_RETENTION_POLICY_SOURCES,
  ALLOWED_RETENTION_STATUSES,
  hasProhibitedKeyRecursive,
  parseStrictRfc3339,
  SHA256_HEX_RE,
} from './protocol.js';

export type McpErrorCategory =
  | 'MCP_DISABLED'
  | 'INVALID_PARAMS'
  | 'NOT_FOUND'
  | 'FORBIDDEN'
  | 'STALE_CURSOR'
  | 'STALE_CONTEXT'
  | 'RATE_LIMITED'
  | 'TRANSIENT_UNAVAILABLE'
  | 'OUTPUT_POLICY_BLOCKED';

export class FilesMcpError extends Error {
  readonly category: McpErrorCategory;
  readonly retryable: boolean;
  readonly statusCode: number | null;
  readonly retryAfterSeconds: number | null;

  constructor(
    category: McpErrorCategory,
    message: string,
    opts?: { retryable?: boolean; statusCode?: number | null; retryAfterSeconds?: number | null }
  ) {
    super(message);
    this.name = 'FilesMcpError';
    this.category = category;
    this.retryable = Boolean(opts?.retryable);
    this.statusCode = opts?.statusCode ?? null;
    this.retryAfterSeconds = opts?.retryAfterSeconds ?? null;
  }
}

export interface OltpPrincipalMeResponse {
  user: {
    id: string;
    tenantId: string;
    role: string;
    userType: 'member' | 'guest';
    status: 'active' | 'suspended';
    apiToken?: {
      id: string;
      scopes: string[];
      folderIds: string[];
      includeSubfolders: boolean;
      expiresAt: string;
    };
  };
  accessEpoch: string;
  mcpSyntheticEligible: boolean;
}

export interface OltpSingleVersionResponse {
  fileId: string;
  displayName?: string;
  classification: string;
  currentVersion: number;
  currentVersionId: string | null;
  evaluatedAt: string;
  accessEpoch: string;
  version: {
    versionId: string;
    versionNum: number;
    sizeBytes: number;
    mimeType: string | null;
    sha256Status: 'verified' | 'unknown';
    verifiedSha256: string | null;
    restoredFromVersionId: string | null;
    createdAt: string;
    isCurrent: boolean;
    retention: {
      status: string;
      policySource: string | null;
      retainUntil: string | null;
    };
  };
}

export interface OltpVersionListResponse {
  fileId: string;
  currentVersion: number;
  currentVersionId: string | null;
  evaluatedAt: string;
  accessEpoch: string;
  versions: Array<{
    versionId: string;
    versionNum: number;
    sizeBytes: number;
    createdAt: string;
    isCurrent: boolean;
  }>;
  nextCursor: string | null;
}

export interface OltpSearchFilesResponse {
  items: Array<{
    id: string;
    name: string;
    updatedAt: string;
    currentVersionId: string | null;
  }>;
  totalCount: number | null;
  nextCursor: string | null;
  accessEpoch: string;
}

const MAX_RESPONSE_BODY_BYTES = 256 * 1024;
const MALFORMED_UPSTREAM = () =>
  new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Malformed upstream response', {
    retryable: false,
  });

function isPlainObject(raw: unknown): raw is Record<string, unknown> {
  return Boolean(raw && typeof raw === 'object' && !Array.isArray(raw));
}

function isNonEmptyString(raw: unknown): raw is string {
  return typeof raw === 'string' && raw.length > 0;
}

function isNullableString(raw: unknown): raw is string | null {
  return raw === null || typeof raw === 'string';
}

function isSafePrincipalId(raw: unknown): raw is string {
  return typeof raw === 'string' && raw.length > 0 && raw.length <= 128 && /^[A-Za-z0-9._:-]+$/.test(raw);
}

function validatePrincipalDto(raw: unknown): OltpPrincipalMeResponse {
  if (
    !isPlainObject(raw) ||
    hasProhibitedKeyRecursive(raw) ||
    !isPlainObject(raw.user) ||
    !isNonEmptyString(raw.accessEpoch) ||
    typeof raw.mcpSyntheticEligible !== 'boolean'
  ) {
    throw MALFORMED_UPSTREAM();
  }
  const u = raw.user;
  if (
    !isSafePrincipalId(u.id) ||
    !isSafePrincipalId(u.tenantId) ||
    !isNonEmptyString(u.role) ||
    (u.userType !== 'member' && u.userType !== 'guest') ||
    (u.status !== 'active' && u.status !== 'suspended')
  ) {
    throw MALFORMED_UPSTREAM();
  }
  let apiToken: OltpPrincipalMeResponse['user']['apiToken'];
  if (u.apiToken !== undefined) {
    if (!isPlainObject(u.apiToken)) throw MALFORMED_UPSTREAM();
    const t = u.apiToken;
    if (
      !isSafePrincipalId(t.id) ||
      !Array.isArray(t.scopes) ||
      !t.scopes.every((s) => typeof s === 'string') ||
      !Array.isArray(t.folderIds) ||
      !t.folderIds.every((f) => typeof f === 'string') ||
      typeof t.includeSubfolders !== 'boolean' ||
      !isNonEmptyString(t.expiresAt)
    ) {
      throw MALFORMED_UPSTREAM();
    }
    apiToken = {
      id: t.id,
      scopes: t.scopes as string[],
      folderIds: t.folderIds as string[],
      includeSubfolders: t.includeSubfolders,
      expiresAt: t.expiresAt,
    };
  }
    return {
    user: {
      id: u.id,
      tenantId: u.tenantId,
      role: u.role,
      userType: u.userType,
      status: u.status,
      ...(apiToken ? { apiToken } : {}),
    },
    accessEpoch: raw.accessEpoch,
    mcpSyntheticEligible: raw.mcpSyntheticEligible,
  };
}

function validateSingleVersionDto(raw: unknown): OltpSingleVersionResponse {
  if (!isPlainObject(raw) || hasProhibitedKeyRecursive(raw)) throw MALFORMED_UPSTREAM();
  if (
    !isNonEmptyString(raw.fileId) ||
    !isNonEmptyString(raw.classification) ||
    !ALLOWED_CLASSIFICATIONS.has(raw.classification) ||
    typeof raw.currentVersion !== 'number' ||
    !Number.isSafeInteger(raw.currentVersion) ||
    raw.currentVersion < 0 ||
    !isNullableString(raw.currentVersionId) ||
    (raw.currentVersionId !== null && raw.currentVersionId.length === 0) ||
    parseStrictRfc3339(raw.evaluatedAt) === null ||
    !isNonEmptyString(raw.accessEpoch) ||
    !isPlainObject(raw.version)
  ) {
    throw MALFORMED_UPSTREAM();
  }
  const v = raw.version;
  if (
    !isNonEmptyString(v.versionId) ||
    typeof v.versionNum !== 'number' ||
    !Number.isSafeInteger(v.versionNum) ||
    v.versionNum < 1 ||
    typeof v.sizeBytes !== 'number' ||
    !Number.isSafeInteger(v.sizeBytes) ||
    v.sizeBytes < 0 ||
    !isNullableString(v.mimeType) ||
    (v.sha256Status !== 'verified' && v.sha256Status !== 'unknown') ||
    !isNullableString(v.verifiedSha256) ||
    !isNullableString(v.restoredFromVersionId) ||
    parseStrictRfc3339(v.createdAt) === null ||
    typeof v.isCurrent !== 'boolean' ||
    !isPlainObject(v.retention) ||
    !isNonEmptyString(v.retention.status) ||
    !ALLOWED_RETENTION_STATUSES.has(v.retention.status) ||
    !isNullableString(v.retention.policySource) ||
    (v.retention.policySource !== null &&
      !ALLOWED_RETENTION_POLICY_SOURCES.has(v.retention.policySource)) ||
    !isNullableString(v.retention.retainUntil) ||
    (v.retention.retainUntil !== null && parseStrictRfc3339(v.retention.retainUntil) === null)
  ) {
    throw MALFORMED_UPSTREAM();
  }
  if (v.sha256Status === 'verified') {
    if (typeof v.verifiedSha256 !== 'string' || !SHA256_HEX_RE.test(v.verifiedSha256)) {
      throw MALFORMED_UPSTREAM();
    }
  } else if (v.verifiedSha256 !== null) {
    throw MALFORMED_UPSTREAM();
  }
  if (raw.displayName !== undefined && typeof raw.displayName !== 'string') {
    throw MALFORMED_UPSTREAM();
  }
  return {
    fileId: raw.fileId,
    ...(raw.displayName !== undefined ? { displayName: raw.displayName } : {}),
    classification: raw.classification,
    currentVersion: raw.currentVersion,
    currentVersionId: raw.currentVersionId,
    evaluatedAt: raw.evaluatedAt as string,
    accessEpoch: raw.accessEpoch,
    version: {
      versionId: v.versionId,
      versionNum: v.versionNum,
      sizeBytes: v.sizeBytes,
      mimeType: v.mimeType,
      sha256Status: v.sha256Status,
      verifiedSha256: v.verifiedSha256,
      restoredFromVersionId: v.restoredFromVersionId,
      createdAt: v.createdAt as string,
      isCurrent: v.isCurrent,
      retention: {
        status: v.retention.status,
        policySource: v.retention.policySource,
        retainUntil: v.retention.retainUntil,
      },
    },
  };
}

function validateVersionListDto(raw: unknown): OltpVersionListResponse {
  if (!isPlainObject(raw) || hasProhibitedKeyRecursive(raw)) throw MALFORMED_UPSTREAM();
  if (
    !isNonEmptyString(raw.fileId) ||
    typeof raw.currentVersion !== 'number' ||
    !Number.isSafeInteger(raw.currentVersion) ||
    raw.currentVersion < 0 ||
    !isNullableString(raw.currentVersionId) ||
    (raw.currentVersionId !== null && raw.currentVersionId.length === 0) ||
    parseStrictRfc3339(raw.evaluatedAt) === null ||
    !isNonEmptyString(raw.accessEpoch) ||
    !isNullableString(raw.nextCursor) ||
    !Array.isArray(raw.versions)
  ) {
    throw MALFORMED_UPSTREAM();
  }
  const versions = raw.versions.map((row) => {
    if (
      !isPlainObject(row) ||
      !isNonEmptyString(row.versionId) ||
      typeof row.versionNum !== 'number' ||
      !Number.isSafeInteger(row.versionNum) ||
      row.versionNum < 1 ||
      typeof row.sizeBytes !== 'number' ||
      !Number.isSafeInteger(row.sizeBytes) ||
      row.sizeBytes < 0 ||
      parseStrictRfc3339(row.createdAt) === null ||
      typeof row.isCurrent !== 'boolean'
    ) {
      throw MALFORMED_UPSTREAM();
    }
    return {
      versionId: row.versionId,
      versionNum: row.versionNum,
      sizeBytes: row.sizeBytes,
      createdAt: row.createdAt as string,
      isCurrent: row.isCurrent,
    };
  });
  return {
    fileId: raw.fileId,
    currentVersion: raw.currentVersion,
    currentVersionId: raw.currentVersionId,
    evaluatedAt: raw.evaluatedAt as string,
    accessEpoch: raw.accessEpoch,
    versions,
    nextCursor: raw.nextCursor,
  };
}

function validateSearchFilesDto(raw: unknown): OltpSearchFilesResponse {
  if (!isPlainObject(raw) || hasProhibitedKeyRecursive(raw)) throw MALFORMED_UPSTREAM();
  // Reject non-string/non-null envelope fields and prohibited keys strictly before projection (P1-03, R2-P2-01).
  if (
    !isNullableString(raw.nextCursor) ||
    (raw.totalCount !== null &&
      (typeof raw.totalCount !== 'number' || !Number.isSafeInteger(raw.totalCount) || raw.totalCount < 0)) ||
    !isNonEmptyString(raw.accessEpoch) ||
    !Array.isArray(raw.items)
  ) {
    throw MALFORMED_UPSTREAM();
  }
  const items = raw.items.map((item) => {
    if (
      !isPlainObject(item) ||
      !isNonEmptyString(item.id) ||
      typeof item.name !== 'string' ||
      parseStrictRfc3339(item.updatedAt) === null ||
      !isNullableString(item.currentVersionId) ||
      (item.currentVersionId !== null && item.currentVersionId.length === 0)
    ) {
      throw MALFORMED_UPSTREAM();
    }
    return {
      id: item.id,
      name: item.name,
      updatedAt: item.updatedAt as string,
      currentVersionId: item.currentVersionId,
    };
  });
  return {
    items,
    totalCount: raw.totalCount,
    nextCursor: raw.nextCursor,
    accessEpoch: raw.accessEpoch,
  };
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Upstream response exceeded byte limit', {
        retryable: false,
        statusCode: res.status,
      });
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Upstream response exceeded byte limit', {
        retryable: false,
        statusCode: res.status,
      });
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function mapHttpError(
  method: 'GET' | 'POST',
  status: number,
  code?: string,
  retryAfterHeader?: string | null
): FilesMcpError {
  if (status === 404) {
    return new FilesMcpError(
      'NOT_FOUND',
      code === 'VERSION_NOT_FOUND' ? 'Version not found' : 'Target not found',
      { retryable: false, statusCode: 404 }
    );
  }
  if (status === 401 || status === 403) {
    return new FilesMcpError('FORBIDDEN', 'Access denied or credentials invalid', {
      retryable: false,
      statusCode: status,
    });
  }
  if (status === 409 && code === 'STALE_CONTEXT') {
    return new FilesMcpError('STALE_CONTEXT', 'Authorization context changed before delivery', {
      retryable: false,
      statusCode: 409,
    });
  }
  if (status === 409 && code === 'STALE_CURSOR') {
    return new FilesMcpError('STALE_CURSOR', 'Pagination cursor is stale or principal mismatch', {
      retryable: false,
      statusCode: 409,
    });
  }
  if (status === 400) {
    return new FilesMcpError('INVALID_PARAMS', 'Request rejected as invalid', {
      retryable: false,
      statusCode: 400,
    });
  }
  if (status === 429) {
    const parsedRetry =
      retryAfterHeader && /^[0-9]{1,5}$/.test(retryAfterHeader.trim())
        ? Number.parseInt(retryAfterHeader.trim(), 10)
        : null;
    // P2-05: Never immediately retry 429 inside the adapter; surface to caller with retry metadata.
    return new FilesMcpError('RATE_LIMITED', 'Upstream rate limit exceeded', {
      retryable: false,
      statusCode: 429,
      retryAfterSeconds: parsedRetry,
    });
  }
  return new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Upstream service temporarily unavailable', {
    // R3-P3-02: Only GET 5xx responses are retryable inside the adapter (POST audit-and-verify is not).
    retryable: method === 'GET' && status >= 500,
    statusCode: status,
  });
}

export class OltpMcpHttpClient {
  private readonly config: FilesMcpConfig;
  private readonly fetchImpl: typeof fetch;

  constructor(config: FilesMcpConfig, fetchImpl: typeof fetch = fetch) {
    this.config = config;
    this.fetchImpl = fetchImpl;
  }

  private async requestJson<T>(
    method: 'GET' | 'POST',
    pathWithQuery: string,
    correlationId: string,
    opts?: {
      body?: Record<string, unknown>;
      deadlineMs?: number;
      signal?: AbortSignal;
      validator: (raw: unknown) => T;
    }
  ): Promise<T> {
    const url = `${this.config.baseUrl}${pathWithQuery}`;
    const maxAttempts = method === 'GET' ? this.config.maxRetries + 1 : 1;
    const deadlineMs = opts?.deadlineMs ?? Date.now() + this.config.requestTimeoutMs;

    let lastError: FilesMcpError | null = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Upstream request deadline exceeded', {
          retryable: false,
        });
      }
      const controller = new AbortController();
      const timeout = setTimeout(
        () => controller.abort(),
        Math.min(this.config.requestTimeoutMs, remainingMs)
      );
      const onParentAbort = () => controller.abort();
      if (opts?.signal) {
        if (opts.signal.aborted) {
          clearTimeout(timeout);
          throw new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Request aborted', { retryable: false });
        }
        opts.signal.addEventListener('abort', onParentAbort, { once: true });
      }
      try {
        const headers: Record<string, string> = {
          Accept: 'application/json',
          Authorization: `Bearer ${this.config.apiToken}`,
          'X-Request-Id': correlationId,
        };
        if (this.config.expectedActorId) {
          headers['X-Oltp-Expected-Actor-Id'] = this.config.expectedActorId;
        }
        let bodyText: string | undefined;
        if (method === 'POST' && opts?.body) {
          headers['Content-Type'] = 'application/json';
          bodyText = JSON.stringify(opts.body);
        }
        const res = await this.fetchImpl(url, {
          method,
          headers,
          ...(bodyText !== undefined ? { body: bodyText } : {}),
          redirect: 'error',
          signal: controller.signal,
        });
        const text = await readBoundedText(res, MAX_RESPONSE_BODY_BYTES);
        if (!res.ok) {
          let code: string | undefined;
          try {
            const errJson = JSON.parse(text) as { code?: unknown };
            if (typeof errJson?.code === 'string') code = errJson.code;
          } catch {
            // Non-JSON error body
          }
          const mapped = mapHttpError(method, res.status, code, res.headers.get('retry-after'));
          if (!mapped.retryable || attempt >= maxAttempts) {
            throw mapped;
          }
          lastError = mapped;
          continue;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch {
          throw MALFORMED_UPSTREAM();
        }
        return opts!.validator(parsed);
      } catch (err) {
        if (err instanceof FilesMcpError) {
          if (!err.retryable || attempt >= maxAttempts) throw err;
          lastError = err;
          continue;
        }
        const isAbort = err instanceof Error && err.name === 'AbortError';
        const transient = new FilesMcpError(
          'TRANSIENT_UNAVAILABLE',
          isAbort ? 'Upstream request timed out' : 'Upstream network failure',
          { retryable: !opts?.signal?.aborted && attempt < maxAttempts }
        );
        if (!transient.retryable || attempt >= maxAttempts) {
          throw transient;
        }
        lastError = transient;
      } finally {
        clearTimeout(timeout);
        if (opts?.signal) {
          opts.signal.removeEventListener('abort', onParentAbort);
        }
      }
    }
    throw (
      lastError ??
      new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Upstream service temporarily unavailable', {
        retryable: false,
      })
    );
  }

  getPrincipal(
    correlationId: string,
    deadlineMs?: number,
    signal?: AbortSignal
  ): Promise<OltpPrincipalMeResponse> {
    return this.requestJson('GET', '/v1/oltp/auth/me', correlationId, {
      deadlineMs,
      signal,
      validator: validatePrincipalDto,
    });
  }

  getFileVersion(
    fileId: string,
    versionId: string,
    correlationId: string,
    deadlineMs?: number,
    signal?: AbortSignal
  ): Promise<OltpSingleVersionResponse> {
    return this.requestJson(
      'GET',
      `/v1/oltp/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(versionId)}`,
      correlationId,
      { deadlineMs, signal, validator: validateSingleVersionDto }
    );
  }

  listFileVersions(
    input: { fileId: string; limit: number; cursor?: string },
    correlationId: string,
    deadlineMs?: number,
    signal?: AbortSignal
  ): Promise<OltpVersionListResponse> {
    const params = new URLSearchParams();
    params.set('limit', String(input.limit));
    if (input.cursor) params.set('cursor', input.cursor);
    return this.requestJson(
      'GET',
      `/v1/oltp/files/${encodeURIComponent(input.fileId)}/versions?${params.toString()}`,
      correlationId,
      { deadlineMs, signal, validator: validateVersionListDto }
    );
  }

  findFiles(
    input: {
      folderId: string;
      includeSubfolders: boolean;
      nameQuery?: string;
      updatedFrom?: string;
      updatedTo?: string;
      limit: number;
      cursor?: string;
    },
    correlationId: string,
    deadlineMs?: number,
    signal?: AbortSignal
  ): Promise<OltpSearchFilesResponse> {
    const params = new URLSearchParams();
    if (input.includeSubfolders) {
      params.set('subtreeAncestorId', input.folderId);
    } else {
      params.set('folderId', input.folderId);
    }
    // P1-01: Always sort by updated_at (not name) so continuation cursors never encode filenames.
    params.set('sortBy', 'updated_at');
    params.set('sortDir', 'desc');
    params.set('includeTotalCount', 'false');
    params.set('limit', String(input.limit));
    if (input.nameQuery) params.set('q', input.nameQuery);
    if (input.updatedFrom) params.set('updatedFrom', input.updatedFrom);
    if (input.updatedTo) params.set('updatedTo', input.updatedTo);
    if (input.cursor) params.set('cursor', input.cursor);
    return this.requestJson('GET', `/v1/oltp/files/search?${params.toString()}`, correlationId, {
      deadlineMs,
      signal,
      validator: validateSearchFilesDto,
    });
  }

  auditAndVerifyDelivery(
    body: {
      toolName: 'get_file_version' | 'list_file_versions' | 'find_files';
      expectedAccessEpoch: string;
      syntheticOnly: boolean;
      fileId?: string;
      versionId?: string;
      deliveredVersionIds?: string[];
      expectedCurrentVersionId?: string | null;
      folderId?: string;
      includeSubfolders?: boolean;
      deliveredFileIds?: string[];
      deliveredFileCurrentVersionIds?: Array<string | null>;
      resultCount: number;
    },
    correlationId: string,
    deadlineMs?: number,
    signal?: AbortSignal
  ): Promise<{ ok: true; accessEpoch: string }> {
    return this.requestJson('POST', '/v1/oltp/mcp/audit-and-verify', correlationId, {
      body,
      deadlineMs,
      signal,
      validator: (raw) => {
        if (
          !isPlainObject(raw) ||
          hasProhibitedKeyRecursive(raw) ||
          raw.ok !== true ||
          !isNonEmptyString(raw.accessEpoch)
        ) {
          throw MALFORMED_UPSTREAM();
        }
        return { ok: true as const, accessEpoch: raw.accessEpoch };
      },
    });
  }
}
