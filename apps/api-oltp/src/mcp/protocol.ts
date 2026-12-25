import type { FilesMcpConfig } from './config.js';

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export const ALLOWED_MCP_TOOL_NAMES = new Set([
  'get_file_version',
  'list_file_versions',
  'find_files',
] as const);

export type AllowedMcpToolName = 'get_file_version' | 'list_file_versions' | 'find_files';

export const PROHIBITED_OUTPUT_KEYS = new Set([
  'content',
  'body',
  'signedUrl',
  'downloadUrl',
  'objectKey',
  'storageBucket',
  'tokenHash',
  'authorization',
  'credentials',
  'secret',
  'apiKey',
  'internalKey',
  'signed_url',
  'download_url',
  'object_key',
  'storage_bucket',
  'token_hash',
  'api_key',
  'internal_key',
]);

export interface McpToolDefinition {
  name: AllowedMcpToolName;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: false;
  };
}

export interface GetFileVersionArgs {
  fileId: string;
  versionId: string;
}

export interface ListFileVersionsArgs {
  fileId: string;
  limit: number;
  cursor?: string;
}

export interface FindFilesArgs {
  folderAlias: string;
  nameQuery?: string;
  updatedFrom?: string;
  updatedTo?: string;
  limit: number;
  cursor?: string;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; message: string };

const MAX_ID_LENGTH = 128;
const MAX_CURSOR_LENGTH = 1024;
const MAX_QUERY_LENGTH = 128;
const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const STRICT_RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(?:Z|([+-])(\d{2}):(\d{2}))$/;

export const ALLOWED_CLASSIFICATIONS = new Set([
  'unset',
  'public',
  'internal',
  'confidential',
]);

export const ALLOWED_RETENTION_STATUSES = new Set([
  'protected',
  'eligible_for_deletion',
  'no_guarantee',
]);

export const ALLOWED_RETENTION_POLICY_SOURCES = new Set([
  'folder_policy',
  'classification_policy',
  'explicit_backfill',
]);

export const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

/**
 * Validates strict RFC 3339 timestamps with calendar-component verification and
 * millisecond precision (0..3 fractional digits). Rejects rolled dates such as
 * `2026-02-30T00:00:00Z`, `24:00:00`, and silently truncated microsecond values.
 */
export function parseStrictRfc3339(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const match = STRICT_RFC3339_RE.exec(raw);
  if (!match) return null;
  const year = Number.parseInt(match[1]!, 10);
  const month = Number.parseInt(match[2]!, 10);
  const day = Number.parseInt(match[3]!, 10);
  const hour = Number.parseInt(match[4]!, 10);
  const minute = Number.parseInt(match[5]!, 10);
  const second = Number.parseInt(match[6]!, 10);
  // R3-P1-01: Enforce PostgreSQL-compatible AD year range (0001..9999) both before and after UTC normalization.
  if (year < 1 || year > 9999) return null;
  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour < 0 || hour > 23) return null;
  if (minute < 0 || minute > 59) return null;
  if (second < 0 || second > 59) return null;
  if (match[8] !== undefined) {
    const offHour = Number.parseInt(match[9]!, 10);
    const offMinute = Number.parseInt(match[10]!, 10);
    if (offHour < 0 || offHour > 23 || offMinute < 0 || offMinute > 59) {
      return null;
    }
  }
  const parsedMs = Date.parse(raw);
  if (!Number.isFinite(parsedMs)) return null;
  const utcDate = new Date(parsedMs);
  const utcYear = utcDate.getUTCFullYear();
  if (utcYear < 1 || utcYear > 9999) return null;
  return utcDate.toISOString();
}

function isSafeId(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!SAFE_ID_RE.test(trimmed)) return false;
  if (trimmed === '.' || trimmed === '..') return false;
  return true;
}

function assertPlainObject(raw: unknown): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  return raw as Record<string, unknown>;
}

function hasUnknownKey(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) return true;
  }
  return false;
}

export function hasProhibitedKeyRecursive(value: unknown, depth = 0): boolean {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  // R3-P2-01: Fail closed on excessive nesting instead of silently stopping inspection.
  if (depth > 8) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasProhibitedKeyRecursive(item, depth + 1));
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (PROHIBITED_OUTPUT_KEYS.has(k)) return true;
    if (hasProhibitedKeyRecursive(v, depth + 1)) return true;
  }
  return false;
}

export function buildToolDefinitions(config: FilesMcpConfig): McpToolDefinition[] {
  const aliases = Object.keys(config.folderAliases).sort();
  const readOnlyAnnotations = {
    readOnlyHint: true as const,
    destructiveHint: false as const,
    idempotentHint: true as const,
    openWorldHint: false as const,
  };

  const getFileVersionTool: McpToolDefinition = {
    name: 'get_file_version',
    description:
      'Retrieve read-only metadata for a specific immutable file version. Never returns file content, signed URLs, or storage keys, and never falls back to the latest version when versionId does not match.',
    annotations: readOnlyAnnotations,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['fileId', 'versionId'],
      properties: {
        fileId: { type: 'string', minLength: 1, maxLength: MAX_ID_LENGTH },
        versionId: { type: 'string', minLength: 1, maxLength: MAX_ID_LENGTH },
      },
    },
    outputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['untrustedExternalData', 'version'],
      properties: {
        untrustedExternalData: { type: 'boolean', const: true },
        version: {
          type: 'object',
          additionalProperties: false,
          required: [
            'fileId',
            'versionId',
            'versionNum',
            'sizeBytes',
            'createdAt',
            'isCurrent',
            'classification',
            'sha256Status',
            'retentionStatus',
            'evaluatedAt',
          ],
          properties: {
            fileId: { type: 'string' },
            versionId: { type: 'string' },
            versionNum: { type: 'integer', minimum: 1 },
            sizeBytes: { type: 'integer', minimum: 0 },
            createdAt: { type: 'string' },
            isCurrent: { type: 'boolean' },
            mimeType: { type: 'string' },
            classification: { type: 'string', enum: ['unset', 'public', 'internal', 'confidential'] },
            sha256Status: { type: 'string', enum: ['verified', 'unknown'] },
            verifiedSha256: { type: 'string' },
            retentionStatus: { type: 'string', enum: ['protected', 'eligible_for_deletion', 'no_guarantee'] },
            retainUntil: { type: 'string' },
            retentionPolicySource: {
              type: 'string',
              enum: ['folder_policy', 'classification_policy', 'explicit_backfill'],
            },
            evaluatedAt: { type: 'string' },
            displayName: { type: 'string' },
          },
        },
      },
    },
  };

  if (!config.enableDiscoveryTools) {
    return [getFileVersionTool];
  }

  const listFileVersionsTool: McpToolDefinition = {
    name: 'list_file_versions',
    description:
      'List read-only version metadata entries for an authorized file with bounded authenticated cursor pagination.',
    annotations: readOnlyAnnotations,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['fileId'],
      properties: {
        fileId: { type: 'string', minLength: 1, maxLength: MAX_ID_LENGTH },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: config.maxPageLimit,
          default: config.defaultPageLimit,
        },
        cursor: { type: 'string', minLength: 1, maxLength: MAX_CURSOR_LENGTH },
      },
    },
    outputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['fileId', 'currentVersion', 'currentVersionId', 'evaluatedAt', 'versions', 'nextCursor'],
      properties: {
        fileId: { type: 'string' },
        currentVersion: { type: 'integer', minimum: 0 },
        currentVersionId: { type: ['string', 'null'] },
        evaluatedAt: { type: 'string' },
        nextCursor: { type: ['string', 'null'] },
        versions: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['versionId', 'versionNum', 'sizeBytes', 'createdAt', 'isCurrent'],
            properties: {
              versionId: { type: 'string' },
              versionNum: { type: 'integer', minimum: 1 },
              sizeBytes: { type: 'integer', minimum: 0 },
              createdAt: { type: 'string' },
              isCurrent: { type: 'boolean' },
            },
          },
        },
      },
    },
  };

  const findFilesTool: McpToolDefinition = {
    name: 'find_files',
    description:
      'Find authorized files within a server-configured folder alias. Returns bounded structured metadata only; filenames are untrusted external data.',
    annotations: readOnlyAnnotations,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['folderAlias'],
      properties: {
        folderAlias: {
          type: 'string',
          ...(aliases.length > 0 ? { enum: aliases } : { minLength: 1, maxLength: 64 }),
        },
        nameQuery: { type: 'string', minLength: 1, maxLength: MAX_QUERY_LENGTH },
        updatedFrom: { type: 'string', format: 'date-time' },
        updatedTo: { type: 'string', format: 'date-time' },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: config.maxPageLimit,
          default: config.defaultPageLimit,
        },
        cursor: { type: 'string', minLength: 1, maxLength: MAX_CURSOR_LENGTH },
      },
    },
    outputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['untrustedExternalData', 'folderAlias', 'files', 'nextCursor'],
      properties: {
        untrustedExternalData: { type: 'boolean', const: true },
        folderAlias: { type: 'string' },
        nextCursor: { type: ['string', 'null'] },
        files: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['fileId', 'updatedAt'],
            properties: {
              fileId: { type: 'string' },
              displayName: { type: 'string' },
              updatedAt: { type: 'string' },
              currentVersionId: { type: 'string' },
            },
          },
        },
      },
    },
  };

  return [getFileVersionTool, listFileVersionsTool, findFilesTool];
}

export function validateToolOutput(
  toolName: AllowedMcpToolName,
  payload: Record<string, unknown>
): boolean {
  if (hasProhibitedKeyRecursive(payload)) return false;
  if (toolName === 'get_file_version') {
    const allowedTop = new Set(['untrustedExternalData', 'version']);
    if (hasUnknownKey(payload, allowedTop)) return false;
    if (payload.untrustedExternalData !== true) return false;
    const v = assertPlainObject(payload.version);
    if (!v) return false;
    const allowedVer = new Set([
      'fileId', 'versionId', 'versionNum', 'sizeBytes', 'createdAt', 'isCurrent',
      'mimeType', 'classification', 'sha256Status', 'verifiedSha256',
      'retentionStatus', 'retainUntil', 'retentionPolicySource', 'evaluatedAt', 'displayName',
    ]);
    if (hasUnknownKey(v, allowedVer)) return false;
    if (
      typeof v.fileId !== 'string' ||
      v.fileId.length === 0 ||
      typeof v.versionId !== 'string' ||
      v.versionId.length === 0 ||
      typeof v.versionNum !== 'number' ||
      !Number.isSafeInteger(v.versionNum) ||
      v.versionNum < 1 ||
      typeof v.sizeBytes !== 'number' ||
      !Number.isSafeInteger(v.sizeBytes) ||
      v.sizeBytes < 0 ||
      parseStrictRfc3339(v.createdAt) === null ||
      typeof v.isCurrent !== 'boolean' ||
      typeof v.classification !== 'string' ||
      !ALLOWED_CLASSIFICATIONS.has(v.classification) ||
      (v.sha256Status !== 'verified' && v.sha256Status !== 'unknown') ||
      typeof v.retentionStatus !== 'string' ||
      !ALLOWED_RETENTION_STATUSES.has(v.retentionStatus) ||
      parseStrictRfc3339(v.evaluatedAt) === null
    ) {
      return false;
    }
    if (v.sha256Status === 'verified') {
      if (typeof v.verifiedSha256 !== 'string' || !SHA256_HEX_RE.test(v.verifiedSha256)) {
        return false;
      }
    } else if (v.verifiedSha256 !== undefined) {
      return false;
    }
    if (v.mimeType !== undefined && typeof v.mimeType !== 'string') return false;
    if (v.displayName !== undefined && typeof v.displayName !== 'string') return false;
    if (v.retainUntil !== undefined && parseStrictRfc3339(v.retainUntil) === null) return false;
    if (
      v.retentionPolicySource !== undefined &&
      (typeof v.retentionPolicySource !== 'string' ||
        !ALLOWED_RETENTION_POLICY_SOURCES.has(v.retentionPolicySource))
    ) {
      return false;
    }
    return true;
  }
  if (toolName === 'list_file_versions') {
    const allowedTop = new Set([
      'fileId', 'currentVersion', 'currentVersionId', 'evaluatedAt', 'versions', 'nextCursor',
    ]);
    if (hasUnknownKey(payload, allowedTop)) return false;
    if (
      typeof payload.fileId !== 'string' ||
      payload.fileId.length === 0 ||
      typeof payload.currentVersion !== 'number' ||
      !Number.isSafeInteger(payload.currentVersion) ||
      payload.currentVersion < 0 ||
      (payload.currentVersionId !== null &&
        (typeof payload.currentVersionId !== 'string' || payload.currentVersionId.length === 0)) ||
      parseStrictRfc3339(payload.evaluatedAt) === null ||
      (payload.nextCursor !== null && typeof payload.nextCursor !== 'string') ||
      !Array.isArray(payload.versions)
    ) {
      return false;
    }
    const allowedRow = new Set(['versionId', 'versionNum', 'sizeBytes', 'createdAt', 'isCurrent']);
    return payload.versions.every((row) => {
      const r = assertPlainObject(row);
      return (
        r !== null &&
        !hasUnknownKey(r, allowedRow) &&
        typeof r.versionId === 'string' &&
        r.versionId.length > 0 &&
        typeof r.versionNum === 'number' &&
        Number.isSafeInteger(r.versionNum) &&
        r.versionNum >= 1 &&
        typeof r.sizeBytes === 'number' &&
        Number.isSafeInteger(r.sizeBytes) &&
        r.sizeBytes >= 0 &&
        parseStrictRfc3339(r.createdAt) !== null &&
        typeof r.isCurrent === 'boolean'
      );
    });
  }
  if (toolName === 'find_files') {
    const allowedTop = new Set(['untrustedExternalData', 'folderAlias', 'files', 'nextCursor']);
    if (hasUnknownKey(payload, allowedTop)) return false;
    if (
      payload.untrustedExternalData !== true ||
      typeof payload.folderAlias !== 'string' ||
      payload.folderAlias.length === 0 ||
      (payload.nextCursor !== null && typeof payload.nextCursor !== 'string') ||
      !Array.isArray(payload.files)
    ) {
      return false;
    }
    const allowedRow = new Set(['fileId', 'displayName', 'updatedAt', 'currentVersionId']);
    return payload.files.every((row) => {
      const r = assertPlainObject(row);
      return (
        r !== null &&
        !hasUnknownKey(r, allowedRow) &&
        typeof r.fileId === 'string' &&
        r.fileId.length > 0 &&
        parseStrictRfc3339(r.updatedAt) !== null &&
        (r.displayName === undefined || typeof r.displayName === 'string') &&
        (r.currentVersionId === undefined ||
          (typeof r.currentVersionId === 'string' && r.currentVersionId.length > 0))
      );
    });
  }
  return false;
}

export function validateGetFileVersionArgs(raw: unknown): ValidationResult<GetFileVersionArgs> {
  const obj = assertPlainObject(raw);
  if (!obj) return { ok: false, message: 'arguments must be a JSON object' };
  if (hasUnknownKey(obj, new Set(['fileId', 'versionId']))) {
    return { ok: false, message: 'Unknown argument field rejected' };
  }
  if (!isSafeId(obj.fileId)) {
    return { ok: false, message: 'fileId must be a valid non-empty identifier' };
  }
  if (!isSafeId(obj.versionId)) {
    return { ok: false, message: 'versionId must be a valid non-empty identifier' };
  }
  return {
    ok: true,
    value: {
      fileId: obj.fileId.trim(),
      versionId: obj.versionId.trim(),
    },
  };
}

export function validateListFileVersionsArgs(
  raw: unknown,
  config: Pick<FilesMcpConfig, 'defaultPageLimit' | 'maxPageLimit'>
): ValidationResult<ListFileVersionsArgs> {
  const obj = assertPlainObject(raw);
  if (!obj) return { ok: false, message: 'arguments must be a JSON object' };
  if (hasUnknownKey(obj, new Set(['fileId', 'limit', 'cursor']))) {
    return { ok: false, message: 'Unknown argument field rejected' };
  }
  if (!isSafeId(obj.fileId)) {
    return { ok: false, message: 'fileId must be a valid non-empty identifier' };
  }
  let limit = config.defaultPageLimit;
  if (obj.limit !== undefined) {
    if (
      typeof obj.limit !== 'number' ||
      !Number.isSafeInteger(obj.limit) ||
      obj.limit < 1 ||
      obj.limit > config.maxPageLimit
    ) {
      return { ok: false, message: `limit must be an integer between 1 and ${config.maxPageLimit}` };
    }
    limit = obj.limit;
  }
  let cursor: string | undefined;
  if (obj.cursor !== undefined) {
    if (
      typeof obj.cursor !== 'string' ||
      obj.cursor.trim().length === 0 ||
      obj.cursor.trim().length > MAX_CURSOR_LENGTH
    ) {
      return { ok: false, message: 'cursor must be a non-empty bounded string' };
    }
    cursor = obj.cursor.trim();
  }
  return {
    ok: true,
    value: {
      fileId: obj.fileId.trim(),
      limit,
      ...(cursor ? { cursor } : {}),
    },
  };
}

export function validateFindFilesArgs(
  raw: unknown,
  config: Pick<FilesMcpConfig, 'defaultPageLimit' | 'maxPageLimit' | 'folderAliases'>
): ValidationResult<FindFilesArgs> {
  const obj = assertPlainObject(raw);
  if (!obj) return { ok: false, message: 'arguments must be a JSON object' };
  if (
    hasUnknownKey(
      obj,
      new Set(['folderAlias', 'nameQuery', 'updatedFrom', 'updatedTo', 'limit', 'cursor'])
    )
  ) {
    return { ok: false, message: 'Unknown argument field rejected' };
  }
  if (typeof obj.folderAlias !== 'string' || obj.folderAlias.trim().length === 0) {
    return { ok: false, message: 'folderAlias must be a non-empty string' };
  }
  const folderAlias = obj.folderAlias.trim();
  if (!Object.prototype.hasOwnProperty.call(config.folderAliases, folderAlias)) {
    return { ok: false, message: 'Unknown or unauthorized folderAlias' };
  }
  let nameQuery: string | undefined;
  if (obj.nameQuery !== undefined) {
    if (
      typeof obj.nameQuery !== 'string' ||
      obj.nameQuery.trim().length === 0 ||
      obj.nameQuery.trim().length > MAX_QUERY_LENGTH
    ) {
      return { ok: false, message: `nameQuery must be 1..${MAX_QUERY_LENGTH} characters` };
    }
    nameQuery = obj.nameQuery.trim();
  }
  let updatedFrom: string | undefined;
  if (obj.updatedFrom !== undefined) {
    const normalized = parseStrictRfc3339(obj.updatedFrom);
    if (normalized === null) {
      return { ok: false, message: 'updatedFrom must be a valid RFC 3339 date-time string' };
    }
    updatedFrom = normalized;
  }
  let updatedTo: string | undefined;
  if (obj.updatedTo !== undefined) {
    const normalized = parseStrictRfc3339(obj.updatedTo);
    if (normalized === null) {
      return { ok: false, message: 'updatedTo must be a valid RFC 3339 date-time string' };
    }
    updatedTo = normalized;
  }
  let limit = config.defaultPageLimit;
  if (obj.limit !== undefined) {
    if (
      typeof obj.limit !== 'number' ||
      !Number.isSafeInteger(obj.limit) ||
      obj.limit < 1 ||
      obj.limit > config.maxPageLimit
    ) {
      return { ok: false, message: `limit must be an integer between 1 and ${config.maxPageLimit}` };
    }
    limit = obj.limit;
  }
  let cursor: string | undefined;
  if (obj.cursor !== undefined) {
    if (
      typeof obj.cursor !== 'string' ||
      obj.cursor.trim().length === 0 ||
      obj.cursor.trim().length > MAX_CURSOR_LENGTH
    ) {
      return { ok: false, message: 'cursor must be a non-empty bounded string' };
    }
    cursor = obj.cursor.trim();
  }
  return {
    ok: true,
    value: {
      folderAlias,
      ...(nameQuery ? { nameQuery } : {}),
      ...(updatedFrom ? { updatedFrom } : {}),
      ...(updatedTo ? { updatedTo } : {}),
      limit,
      ...(cursor ? { cursor } : {}),
    },
  };
}
