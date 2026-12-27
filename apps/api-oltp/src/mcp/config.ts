import {
  assertStrongProductionSecret,
  resolveRuntimeEnvironment,
} from '../security/startup-guards.js';

export interface McpFolderAliasConfig {
  readonly folderId: string;
  readonly includeSubfolders: boolean;
}

export interface FilesMcpConfig {
  readonly enabled: boolean;
  readonly syntheticOnly: boolean;
  readonly enableDiscoveryTools: boolean;
  readonly allowDisplayName: boolean;
  readonly baseUrl: string;
  readonly apiToken: string;
  readonly expectedActorId?: string;
  readonly folderAliases: Readonly<Record<string, McpFolderAliasConfig>>;
  readonly requestTimeoutMs: number;
  readonly maxOutputBytes: number;
  readonly maxRetries: number;
  readonly rateLimitPerMinute: number;
  readonly defaultPageLimit: number;
  readonly maxPageLimit: number;
}

export interface McpAuditLogEntry {
  readonly timestamp: string;
  readonly toolName: string;
  readonly principalSummary: string;
  readonly correlationId: string;
  readonly outcome: 'ok' | 'error';
  readonly resultCount: number;
  readonly durationMs: number;
  readonly errorCategory: string | null;
}

export const DEFAULT_MCP_REQUEST_TIMEOUT_MS = 5_000;
export const DEFAULT_MCP_MAX_OUTPUT_BYTES = 64 * 1024;
export const DEFAULT_MCP_MAX_RETRIES = 2;
export const DEFAULT_MCP_RATE_LIMIT_PER_MINUTE = 60;
export const DEFAULT_MCP_DEFAULT_PAGE_LIMIT = 10;
export const DEFAULT_MCP_MAX_PAGE_LIMIT = 50;

const ALIAS_NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^[0-9]+$/.test(raw.trim())) {
    throw new Error('Invalid integer MCP configuration value');
  }
  const value = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`MCP configuration value out of range (${min}..${max})`);
  }
  return value;
}

function parseFolderAliases(rawJson: string | undefined): Record<string, McpFolderAliasConfig> {
  if (!rawJson || rawJson.trim() === '') {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error('OLTP_MCP_FOLDER_ALIASES must be valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('OLTP_MCP_FOLDER_ALIASES must be a JSON object');
  }
  const result: Record<string, McpFolderAliasConfig> = {};
  for (const [alias, entry] of Object.entries(parsed as Record<string, unknown>)) {
    if (!ALIAS_NAME_RE.test(alias)) {
      throw new Error('Invalid MCP folder alias name');
    }
    if (typeof entry === 'string') {
      const folderId = entry.trim();
      if (!folderId) throw new Error('MCP folder alias has empty folderId');
      result[alias] = { folderId, includeSubfolders: true };
      continue;
    }
    if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      const obj = entry as { folderId?: unknown; includeSubfolders?: unknown };
      if (typeof obj.folderId !== 'string' || obj.folderId.trim().length === 0) {
        throw new Error('MCP folder alias requires non-empty string folderId');
      }
      if (obj.includeSubfolders !== undefined && typeof obj.includeSubfolders !== 'boolean') {
        throw new Error('MCP folder alias includeSubfolders must be boolean');
      }
      result[alias] = {
        folderId: obj.folderId.trim(),
        includeSubfolders: obj.includeSubfolders !== false,
      };
      continue;
    }
    throw new Error('Invalid MCP folder alias config');
  }
  return result;
}

export function validateFilesMcpConfig(
  config: FilesMcpConfig,
  env: NodeJS.ProcessEnv = process.env
): FilesMcpConfig {
  if (!config.enabled) {
    return { ...config, folderAliases: { ...config.folderAliases } };
  }
  // P1-05: Fail closed unless synthetic-only mode is explicitly opted in for this phase.
  if (!config.syntheticOnly) {
    throw new Error(
      'OLTP_MCP_SYNTHETIC_ONLY=true is required while external AI egress policy integration is pending'
    );
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(config.baseUrl);
  } catch {
    throw new Error('OLTP_MCP_BASE_URL must be a valid URL');
  }
  if (parsedUrl.username || parsedUrl.password || parsedUrl.search || parsedUrl.hash) {
    throw new Error('OLTP_MCP_BASE_URL must not contain credentials, query strings, or fragments');
  }
  if (parsedUrl.protocol === 'http:') {
    if (!LOOPBACK_HOSTS.has(parsedUrl.hostname)) {
      throw new Error('Plain HTTP OLTP_MCP_BASE_URL is only permitted for loopback hosts');
    }
  } else if (parsedUrl.protocol !== 'https:') {
    throw new Error('OLTP_MCP_BASE_URL must use https (or loopback http for synthetic testing)');
  }
  if (!config.apiToken || !config.apiToken.startsWith('fls_') || config.apiToken.length < 20) {
    throw new Error('OLTP_MCP_API_TOKEN must be a valid fls_ API token');
  }
  if (resolveRuntimeEnvironment(env) === 'production') {
    if (parsedUrl.protocol !== 'https:') {
      throw new Error('OLTP_MCP_BASE_URL must use https in production');
    }
    assertStrongProductionSecret(config.apiToken.slice(4), {
      settingName: 'OLTP_MCP_API_TOKEN',
      minBytes: 16,
      kind: 'credential',
    });
  }
  for (const [alias, entry] of Object.entries(config.folderAliases)) {
    if (!ALIAS_NAME_RE.test(alias) || !entry.folderId.trim()) {
      throw new Error('Invalid MCP folder alias entry');
    }
  }
  if (
    !Number.isSafeInteger(config.requestTimeoutMs) ||
    config.requestTimeoutMs < 100 ||
    config.requestTimeoutMs > 30_000
  ) {
    throw new Error('requestTimeoutMs must be between 100 and 30000');
  }
  if (
    !Number.isSafeInteger(config.maxOutputBytes) ||
    config.maxOutputBytes < 1_024 ||
    config.maxOutputBytes > 64 * 1024
  ) {
    throw new Error('maxOutputBytes must be between 1024 and 65536');
  }
  if (!Number.isSafeInteger(config.maxRetries) || config.maxRetries < 0 || config.maxRetries > 2) {
    throw new Error('maxRetries must be between 0 and 2');
  }
  if (
    !Number.isSafeInteger(config.rateLimitPerMinute) ||
    config.rateLimitPerMinute < 1 ||
    config.rateLimitPerMinute > 600
  ) {
    throw new Error('rateLimitPerMinute must be between 1 and 600');
  }
  if (
    !Number.isSafeInteger(config.defaultPageLimit) ||
    !Number.isSafeInteger(config.maxPageLimit) ||
    config.defaultPageLimit < 1 ||
    config.maxPageLimit > 50 ||
    config.defaultPageLimit > config.maxPageLimit
  ) {
    throw new Error('defaultPageLimit/maxPageLimit must satisfy 1 <= default <= max <= 50');
  }
  return {
    ...config,
    baseUrl: parsedUrl.origin + parsedUrl.pathname.replace(/\/+$/, ''),
    expectedActorId: config.expectedActorId?.trim() || undefined,
    folderAliases: { ...config.folderAliases },
  };
}

export function loadFilesMcpConfigFromEnv(env: NodeJS.ProcessEnv = process.env): FilesMcpConfig {
  const enabled = env.OLTP_MCP_ENABLED === 'true';
  const rawAliases = parseFolderAliases(env.OLTP_MCP_FOLDER_ALIASES);
  const config: FilesMcpConfig = {
    enabled,
    syntheticOnly: env.OLTP_MCP_SYNTHETIC_ONLY === 'true',
    enableDiscoveryTools: env.OLTP_MCP_DISCOVERY_ENABLED === 'true',
    allowDisplayName: env.OLTP_MCP_ALLOW_DISPLAY_NAME === 'true',
    baseUrl: (env.OLTP_MCP_BASE_URL ?? '').trim(),
    apiToken: (env.OLTP_MCP_API_TOKEN ?? '').trim(),
    expectedActorId: env.OLTP_MCP_EXPECTED_ACTOR_ID?.trim() || undefined,
    folderAliases: rawAliases,
    requestTimeoutMs: parsePositiveInt(
      env.OLTP_MCP_TIMEOUT_MS,
      DEFAULT_MCP_REQUEST_TIMEOUT_MS,
      100,
      30_000
    ),
    maxOutputBytes: parsePositiveInt(
      env.OLTP_MCP_MAX_OUTPUT_BYTES,
      DEFAULT_MCP_MAX_OUTPUT_BYTES,
      1_024,
      64 * 1024
    ),
    maxRetries: parsePositiveInt(env.OLTP_MCP_MAX_RETRIES, DEFAULT_MCP_MAX_RETRIES, 0, 2),
    rateLimitPerMinute: parsePositiveInt(
      env.OLTP_MCP_RATE_LIMIT_PER_MIN,
      DEFAULT_MCP_RATE_LIMIT_PER_MINUTE,
      1,
      600
    ),
    defaultPageLimit: parsePositiveInt(
      env.OLTP_MCP_DEFAULT_LIMIT,
      DEFAULT_MCP_DEFAULT_PAGE_LIMIT,
      1,
      50
    ),
    maxPageLimit: parsePositiveInt(env.OLTP_MCP_MAX_LIMIT, DEFAULT_MCP_MAX_PAGE_LIMIT, 1, 50),
  };
  return validateFilesMcpConfig(config, env);
}
