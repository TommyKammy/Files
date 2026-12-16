export type InspectionProfile = 'not-required' | 'advisory' | 'required';
export type ContentEngineZipMode = 'auto' | 'required' | 'disabled';
export type ClassificationLabel = 'unset' | 'confidential' | 'internal' | 'public';
export type DlpPatternType =
  | 'builtin_credit_card'
  | 'builtin_mynumber'
  | 'builtin_email_bulk'
  | 'custom_regex';
export type DlpAction = 'alert' | 'escalate_confidential';
export type DlpOutcome = 'allow' | 'alert' | 'escalate' | 'blocked' | 'uninspected';
export type ZipCompressionMode = 'store' | 'deflate';
export type CircuitBreakerState = 'closed' | 'open' | 'half_open';

export type ContentEngineErrorCode =
  | 'NOT_CONFIGURED'
  | 'INVALID_CONFIG'
  | 'CIRCUIT_OPEN'
  | 'CONCURRENCY_LIMIT'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'UNAUTHORIZED'
  | 'INVALID_REQUEST'
  | 'UNSUPPORTED_FORMAT'
  | 'LIMIT_EXCEEDED'
  | 'INVALID_RESPONSE';

export type ContentEngineErrorStatus = 400 | 413 | 422 | 500 | 502 | 503 | 504;

export class ContentEngineError extends Error {
  readonly code: ContentEngineErrorCode;
  readonly status: ContentEngineErrorStatus;
  readonly retryable: boolean;
  readonly correlationId?: string;

  constructor(
    code: ContentEngineErrorCode,
    status: ContentEngineErrorStatus,
    message: string,
    options?: { retryable?: boolean; correlationId?: string }
  ) {
    super(message);
    this.name = 'ContentEngineError';
    this.code = code;
    this.status = status;
    this.retryable = options?.retryable ?? false;
    this.correlationId = options?.correlationId;
  }
}

export interface ContentEngineEnvLike {
  CONTENT_ENGINE_BASE_URL?: string;
  CONTENT_ENGINE_INTERNAL_TOKEN?: string;
  CONTENT_ENGINE_TIMEOUT_MS?: string;
  CONTENT_ENGINE_MAX_BODY_BYTES?: string;
  CONTENT_ENGINE_MAX_CONCURRENCY?: string;
  CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD?: string;
  CONTENT_ENGINE_CIRCUIT_RESET_MS?: string;
  CONTENT_ENGINE_DLP_PROFILE?: string;
  CONTENT_ENGINE_ZIP_MODE?: string;
}

export interface ContentEngineConfig {
  baseUrl: string;
  internalToken: string;
  timeoutMs: number;
  maxBodyBytes: number;
  maxConcurrency: number;
  circuitFailureThreshold: number;
  circuitResetMs: number;
}

export interface HealthResponse {
  schemaVersion: 1;
  service: string;
  contractVersion: string;
  status: string;
  capabilities: {
    zip: boolean;
    extract: boolean;
    dlp: boolean;
  };
  limits: {
    maxBodyBytes: number;
    requestTimeoutMs: number;
    maxConcurrency: number;
  };
}

export interface ZipEntryInput {
  archivePath: string;
  data: Uint8Array;
  modifiedAt?: Date;
}

export interface ZipBuildRequest {
  tenantId: string;
  operationId: string;
  compression: ZipCompressionMode;
  maxTotalBytes: number;
  entries: ZipEntryInput[];
  correlationId?: string;
}

export interface ZipBuildResult {
  archiveBytes: Uint8Array;
  archiveSha256: string;
  entryCount: number;
  uncompressedBytes: number | null;
  compression: string | null;
  operationId: string;
}

export interface ExtractTextRequest {
  tenantId: string;
  operationId: string;
  mimeType: string;
  fileName: string;
  maxOutputChars: number;
  bytes: Uint8Array;
  correlationId?: string;
}

export interface ExtractTextResponse {
  schemaVersion: 1;
  operationId: string;
  extractor: string;
  charCount: number;
  truncated: boolean;
  inputSha256: string;
  excerpt: string;
}

export interface DlpRuleSpec {
  ruleId: string;
  ruleName: string;
  patternType: DlpPatternType;
  customPattern?: string;
  action: DlpAction;
}

export interface DlpScanRequest {
  tenantId: string;
  operationId: string;
  classification: ClassificationLabel;
  profile: InspectionProfile;
  text: string;
  rules: DlpRuleSpec[];
  correlationId?: string;
}

export interface DlpRuleMatchEvidence {
  ruleId: string;
  ruleName: string;
  patternType: DlpPatternType;
  action: DlpAction;
  matchCount: number;
}

export interface DlpScanResponse {
  schemaVersion: 1;
  operationId: string;
  profile: InspectionProfile;
  outcome: DlpOutcome;
  inputSha256: string;
  matched: boolean;
  findings: DlpRuleMatchEvidence[];
}

export interface ContentEngineDiagnostics {
  circuitState: CircuitBreakerState;
  consecutiveFailures: number;
  inFlight: number;
  maxConcurrency: number;
  openedAt: number | null;
}

export type DlpProfileExecutionResult =
  | {
      ok: true;
      degraded: false;
      response: DlpScanResponse;
    }
  | {
      ok: false;
      degraded: true;
      errorCode: ContentEngineErrorCode;
      message: string;
    };

export interface ContentEngineClientDeps {
  fetchFn?: typeof fetch;
  now?: () => number;
}

const SCHEMA_VERSION = 1;
const MIN_INTERNAL_TOKEN_BYTES = 32;
export const MAX_DLP_RULES_PER_BATCH = 50;
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BODY_BYTES = 144 * 1024 * 1024;
const HARD_MAX_BODY_BYTES = 160 * 1024 * 1024;
export const WORKERS_SAFE_ZIP_RAW_BYTES = 16 * 1024 * 1024;
export const WORKERS_SAFE_ZIP_BODY_BYTES = 24 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENCY = 8;
const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 3;
const DEFAULT_CIRCUIT_RESET_MS = 15_000;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const CORRELATION_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

const VALID_OUTCOMES: ReadonlySet<DlpOutcome> = new Set([
  'allow',
  'alert',
  'escalate',
  'blocked',
  'uninspected',
]);
const VALID_PATTERN_TYPES: ReadonlySet<DlpPatternType> = new Set([
  'builtin_credit_card',
  'builtin_mynumber',
  'builtin_email_bulk',
  'custom_regex',
]);
const VALID_ACTIONS: ReadonlySet<DlpAction> = new Set(['alert', 'escalate_confidential']);

const EXTRACTABLE_TEXT_EXTENSIONS: ReadonlySet<string> = new Set([
  'txt',
  'md',
  'markdown',
  'csv',
  'tsv',
  'json',
  'xml',
  'yaml',
  'yml',
  'log',
  'ini',
  'conf',
  'toml',
  'sql',
  'env',
  'html',
  'htm',
  'svg',
  'css',
  'js',
  'ts',
  'py',
  'rs',
]);

const EXTRACTABLE_OOXML_EXTENSIONS: ReadonlySet<string> = new Set(['docx', 'xlsx', 'pptx']);

const EXTRACTABLE_OOXML_MIMES: ReadonlySet<string> = new Set([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

const BINARY_NON_EXTRACTABLE_EXTENSIONS: ReadonlySet<string> = new Set([
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'avif',
  'zip',
  'gz',
  'tar',
  '7z',
  'rar',
  'mp4',
  'mov',
  'mp3',
  'wav',
  'exe',
  'bin',
  'doc',
  'xls',
  'ppt',
]);

let globalTestFetchOverride: typeof fetch | null = null;
const cachedClients = new Map<string, ContentEngineClient>();

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function parseStrictBoundedInt(
  raw: string | undefined,
  fieldName: string,
  defaultValue: number,
  min: number,
  max: number
): number {
  if (raw === undefined || raw.trim() === '') {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new ContentEngineError('INVALID_CONFIG', 500, `${fieldName} must be an integer`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new ContentEngineError(
      'INVALID_CONFIG',
      500,
      `${fieldName} must be between ${min} and ${max}`
    );
  }
  return parsed;
}

export function sanitizeCorrelationId(raw: string | undefined): string {
  const trimmed = raw?.trim();
  if (trimmed && CORRELATION_ID_RE.test(trimmed)) {
    return trimmed;
  }
  return `cp-${crypto.randomUUID()}`;
}

export function resolveContentEngineDlpProfile(
  raw: string | undefined,
  defaultProfile: InspectionProfile
): InspectionProfile {
  if (raw === undefined || raw.trim() === '') {
    return defaultProfile;
  }
  const normalized = raw.trim();
  if (normalized === 'not-required' || normalized === 'advisory' || normalized === 'required') {
    return normalized;
  }
  throw new ContentEngineError(
    'INVALID_CONFIG',
    500,
    'CONTENT_ENGINE_DLP_PROFILE has an unsupported value'
  );
}

export function resolveContentEngineZipMode(raw: string | undefined): ContentEngineZipMode {
  if (raw === undefined || raw.trim() === '') {
    return 'auto';
  }
  const normalized = raw.trim();
  if (normalized === 'auto' || normalized === 'required' || normalized === 'disabled') {
    return normalized;
  }
  throw new ContentEngineError(
    'INVALID_CONFIG',
    500,
    'CONTENT_ENGINE_ZIP_MODE has an unsupported value'
  );
}

export function parseContentEngineConfig(env: ContentEngineEnvLike): ContentEngineConfig | null {
  const rawBaseUrl = env.CONTENT_ENGINE_BASE_URL?.trim();
  if (!rawBaseUrl) {
    return null;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawBaseUrl);
  } catch {
    throw new ContentEngineError('INVALID_CONFIG', 500, 'CONTENT_ENGINE_BASE_URL is invalid');
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new ContentEngineError(
      'INVALID_CONFIG',
      500,
      'CONTENT_ENGINE_BASE_URL must use http or https'
    );
  }
  if (parsedUrl.username || parsedUrl.password || parsedUrl.search || parsedUrl.hash) {
    throw new ContentEngineError(
      'INVALID_CONFIG',
      500,
      'CONTENT_ENGINE_BASE_URL must not contain credentials, query, or hash'
    );
  }

  const baseUrl = parsedUrl.toString().replace(/\/+$/, '');
  const token = env.CONTENT_ENGINE_INTERNAL_TOKEN;
  if (typeof token !== 'string' || token.length === 0 || hasControlChars(token)) {
    throw new ContentEngineError(
      'INVALID_CONFIG',
      500,
      'CONTENT_ENGINE_INTERNAL_TOKEN must be configured without control characters'
    );
  }
  const tokenBytes = new TextEncoder().encode(token).byteLength;
  if (tokenBytes < MIN_INTERNAL_TOKEN_BYTES) {
    throw new ContentEngineError(
      'INVALID_CONFIG',
      500,
      `CONTENT_ENGINE_INTERNAL_TOKEN must be at least ${MIN_INTERNAL_TOKEN_BYTES} bytes`
    );
  }

  return {
    baseUrl,
    internalToken: token,
    timeoutMs: parseStrictBoundedInt(
      env.CONTENT_ENGINE_TIMEOUT_MS,
      'CONTENT_ENGINE_TIMEOUT_MS',
      DEFAULT_TIMEOUT_MS,
      100,
      300_000
    ),
    maxBodyBytes: parseStrictBoundedInt(
      env.CONTENT_ENGINE_MAX_BODY_BYTES,
      'CONTENT_ENGINE_MAX_BODY_BYTES',
      DEFAULT_MAX_BODY_BYTES,
      1,
      HARD_MAX_BODY_BYTES
    ),
    maxConcurrency: parseStrictBoundedInt(
      env.CONTENT_ENGINE_MAX_CONCURRENCY,
      'CONTENT_ENGINE_MAX_CONCURRENCY',
      DEFAULT_MAX_CONCURRENCY,
      1,
      256
    ),
    circuitFailureThreshold: parseStrictBoundedInt(
      env.CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD,
      'CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD',
      DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
      1,
      50
    ),
    circuitResetMs: parseStrictBoundedInt(
      env.CONTENT_ENGINE_CIRCUIT_RESET_MS,
      'CONTENT_ENGINE_CIRCUIT_RESET_MS',
      DEFAULT_CIRCUIT_RESET_MS,
      500,
      300_000
    ),
  };
}

export function isWorkersIsolateRuntime(): boolean {
  const nav = (globalThis as { navigator?: { userAgent?: unknown } }).navigator;
  if (nav && nav.userAgent === 'Cloudflare-Workers') {
    return true;
  }
  return (
    typeof (globalThis as { WebSocketPair?: unknown }).WebSocketPair !== 'undefined' &&
    typeof (globalThis as { process?: unknown }).process === 'undefined'
  );
}

export function estimateZipRawBytes(
  entries: ReadonlyArray<Pick<ZipEntryInput, 'data'>>
): number {
  let total = 0;
  for (const entry of entries) {
    total += entry.data.byteLength;
  }
  return total;
}

export function estimateZipRequestBytes(
  req: Pick<ZipBuildRequest, 'tenantId' | 'operationId' | 'entries'>
): number {
  const encoder = new TextEncoder();
  let total =
    256 + encoder.encode(req.tenantId).byteLength + encoder.encode(req.operationId).byteLength;
  for (const entry of req.entries) {
    const base64Len = Math.ceil(entry.data.byteLength / 3) * 4;
    const pathLen = encoder.encode(entry.archivePath).byteLength;
    total += 160 + pathLen * 2 + base64Len;
  }
  return total;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    return '';
  }
  const chunkSize = 0x8000;
  let binary = '';
  for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const input =
    bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
      ? (bytes as Uint8Array<ArrayBuffer>)
      : bytes.slice();
  const digest = await crypto.subtle.digest('SHA-256', input);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function canContentEngineExtract(mimeType: string, fileName: string): boolean {
  const normalizedMime = mimeType.split(';')[0].trim().toLowerCase();
  const dotIdx = fileName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? fileName.slice(dotIdx + 1).toLowerCase() : '';

  if (normalizedMime === 'application/pdf' || ext === 'pdf') {
    return true;
  }
  if (EXTRACTABLE_OOXML_MIMES.has(normalizedMime) || EXTRACTABLE_OOXML_EXTENSIONS.has(ext)) {
    return true;
  }
  if (ext && BINARY_NON_EXTRACTABLE_EXTENSIONS.has(ext)) {
    return false;
  }
  if (normalizedMime.startsWith('text/')) {
    return true;
  }
  if (
    normalizedMime === 'application/json' ||
    normalizedMime === 'application/xml' ||
    normalizedMime === 'application/yaml' ||
    normalizedMime === 'application/x-yaml' ||
    normalizedMime === 'application/csv' ||
    normalizedMime === 'application/javascript' ||
    normalizedMime === 'application/typescript' ||
    normalizedMime === 'application/sql' ||
    normalizedMime === 'image/svg+xml'
  ) {
    return true;
  }
  return Boolean(ext && EXTRACTABLE_TEXT_EXTENSIONS.has(ext));
}

export class ContentEngineClient {
  private readonly config: ContentEngineConfig;
  private internalToken: string;
  private readonly explicitFetch?: typeof fetch;
  private readonly now: () => number;

  private inFlight = 0;
  private circuitState: CircuitBreakerState = 'closed';
  private consecutiveFailures = 0;
  private openedAt: number | null = null;
  private halfOpenProbeInFlight = false;

  constructor(config: ContentEngineConfig, deps?: ContentEngineClientDeps) {
    this.config = { ...config };
    this.internalToken = config.internalToken;
    this.explicitFetch = deps?.fetchFn;
    this.now = deps?.now ?? (() => Date.now());
  }

  updateInternalToken(token: string): void {
    this.internalToken = token;
  }

  getMaxBodyBytes(): number {
    return this.config.maxBodyBytes;
  }

  getZipTransportLimits(): {
    maxBodyBytes: number;
    maxRawBytes: number | null;
    workersBounded: boolean;
  } {
    if (isWorkersIsolateRuntime()) {
      return {
        maxBodyBytes: Math.min(this.config.maxBodyBytes, WORKERS_SAFE_ZIP_BODY_BYTES),
        maxRawBytes: WORKERS_SAFE_ZIP_RAW_BYTES,
        workersBounded: true,
      };
    }
    return {
      maxBodyBytes: this.config.maxBodyBytes,
      maxRawBytes: null,
      workersBounded: false,
    };
  }

  getDiagnostics(): ContentEngineDiagnostics {
    return {
      circuitState: this.circuitState,
      consecutiveFailures: this.consecutiveFailures,
      inFlight: this.inFlight,
      maxConcurrency: this.config.maxConcurrency,
      openedAt: this.openedAt,
    };
  }

  private getFetchFn(): typeof fetch {
    return this.explicitFetch ?? globalTestFetchOverride ?? fetch;
  }

  private acquireCircuitSlot(correlationId: string): boolean {
    if (this.circuitState === 'closed') {
      return false;
    }

    const nowMs = this.now();
    if (this.circuitState === 'open') {
      if (this.openedAt !== null && nowMs - this.openedAt < this.config.circuitResetMs) {
        throw new ContentEngineError(
          'CIRCUIT_OPEN',
          503,
          'content engine circuit breaker is open',
          { retryable: true, correlationId }
        );
      }
      this.circuitState = 'half_open';
      this.halfOpenProbeInFlight = true;
      return true;
    }

    // half_open: allow strictly one concurrent probe request
    if (this.halfOpenProbeInFlight) {
      throw new ContentEngineError(
        'CIRCUIT_OPEN',
        503,
        'content engine circuit breaker half-open probe in progress',
        { retryable: true, correlationId }
      );
    }
    this.halfOpenProbeInFlight = true;
    return true;
  }

  private recordReachable(isHalfOpenProbe: boolean): void {
    this.circuitState = 'closed';
    this.consecutiveFailures = 0;
    this.openedAt = null;
    if (isHalfOpenProbe) {
      this.halfOpenProbeInFlight = false;
    }
  }

  private recordAvailabilityFailure(isHalfOpenProbe: boolean): void {
    if (isHalfOpenProbe) {
      this.halfOpenProbeInFlight = false;
      this.circuitState = 'open';
      this.openedAt = this.now();
      this.consecutiveFailures = this.config.circuitFailureThreshold;
      return;
    }

    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.config.circuitFailureThreshold) {
      this.circuitState = 'open';
      this.openedAt = this.now();
    }
  }

  private releaseUnusedHalfOpenProbe(isHalfOpenProbe: boolean): void {
    if (isHalfOpenProbe) {
      this.halfOpenProbeInFlight = false;
    }
  }

  private async executeIsolated<T>(
    correlationId: string,
    operation: (signal: AbortSignal) => Promise<{
      result: T;
    }>
  ): Promise<T> {
    if (this.inFlight >= this.config.maxConcurrency) {
      throw new ContentEngineError(
        'CONCURRENCY_LIMIT',
        503,
        'control plane content engine concurrency limit reached',
        { retryable: true, correlationId }
      );
    }

    const isHalfOpenProbe = this.acquireCircuitSlot(correlationId);
    this.inFlight += 1;

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.config.timeoutMs);

    try {
      const outcome = await operation(controller.signal);
      this.recordReachable(isHalfOpenProbe);
      return outcome.result;
    } catch (err) {
      if (err instanceof ContentEngineError) {
        const isClientFault =
          err.code === 'INVALID_REQUEST' ||
          err.code === 'UNSUPPORTED_FORMAT' ||
          err.code === 'LIMIT_EXCEEDED';
        if (isClientFault) {
          this.recordReachable(isHalfOpenProbe);
        } else {
          this.recordAvailabilityFailure(isHalfOpenProbe);
        }
        throw err;
      }

      this.recordAvailabilityFailure(isHalfOpenProbe);
      if (timedOut) {
        throw new ContentEngineError(
          'TIMEOUT',
          504,
          'content engine request timed out',
          { retryable: true, correlationId }
        );
      }
      throw new ContentEngineError(
        'UNAVAILABLE',
        503,
        'content engine service unavailable',
        { retryable: true, correlationId }
      );
    } finally {
      clearTimeout(timer);
      this.inFlight = Math.max(0, this.inFlight - 1);
      if (this.circuitState !== 'half_open') {
        this.releaseUnusedHalfOpenProbe(isHalfOpenProbe);
      } else {
        this.halfOpenProbeInFlight = false;
      }
    }
  }

  private async mapErrorResponse(
    response: Response,
    correlationId: string
  ): Promise<ContentEngineError> {
    let remoteMessage = '';
    try {
      const text = await response.text();
      if (text) {
        const parsed = JSON.parse(text) as unknown;
        if (isPlainObject(parsed) && typeof parsed.message === 'string') {
          remoteMessage = parsed.message.slice(0, 240);
        }
      }
    } catch {
      remoteMessage = '';
    }

    const msgSuffix = remoteMessage ? `: ${remoteMessage}` : '';
    switch (response.status) {
      case 400:
        return new ContentEngineError(
          'INVALID_REQUEST',
          400,
          `content engine rejected request${msgSuffix}`,
          { retryable: false, correlationId }
        );
      case 401:
      case 403:
        return new ContentEngineError(
          'UNAUTHORIZED',
          502,
          'content engine internal authentication failed',
          { retryable: false, correlationId }
        );
      case 413:
        return new ContentEngineError(
          'LIMIT_EXCEEDED',
          413,
          `content engine size or resource limit exceeded${msgSuffix}`,
          { retryable: false, correlationId }
        );
      case 422:
        return new ContentEngineError(
          'UNSUPPORTED_FORMAT',
          422,
          `content engine rejected unsupported format${msgSuffix}`,
          { retryable: false, correlationId }
        );
      case 504:
        return new ContentEngineError(
          'TIMEOUT',
          504,
          'content engine timed out',
          { retryable: true, correlationId }
        );
      default:
        return new ContentEngineError(
          'UNAVAILABLE',
          503,
          `content engine returned status ${response.status}`,
          { retryable: response.status >= 500, correlationId }
        );
    }
  }

  private async parseJsonBody(
    response: Response,
    correlationId: string
  ): Promise<Record<string, unknown>> {
    let rawText: string;
    try {
      rawText = await response.text();
    } catch (err) {
      throw err instanceof Error ? err : new Error('failed to read response body');
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw new ContentEngineError(
        'INVALID_RESPONSE',
        502,
        'content engine returned malformed JSON',
        { retryable: false, correlationId }
      );
    }

    if (!isPlainObject(parsed)) {
      throw new ContentEngineError(
        'INVALID_RESPONSE',
        502,
        'content engine response must be a JSON object',
        { retryable: false, correlationId }
      );
    }
    return parsed;
  }

  async health(correlationId?: string): Promise<HealthResponse> {
    const corrId = sanitizeCorrelationId(correlationId);
    const fetchFn = this.getFetchFn();

    return this.executeIsolated(corrId, async (signal) => {
      const response = await fetchFn(`${this.config.baseUrl}/health`, {
        method: 'GET',
        headers: {
          'x-correlation-id': corrId,
        },
        signal,
      });

      if (!response.ok) {
        throw await this.mapErrorResponse(response, corrId);
      }

      const body = await this.parseJsonBody(response, corrId);
      if (
        body.schemaVersion !== SCHEMA_VERSION ||
        typeof body.service !== 'string' ||
        typeof body.contractVersion !== 'string' ||
        body.status !== 'ok' ||
        !isPlainObject(body.capabilities) ||
        !isPlainObject(body.limits) ||
        typeof body.capabilities.zip !== 'boolean' ||
        typeof body.capabilities.extract !== 'boolean' ||
        typeof body.capabilities.dlp !== 'boolean' ||
        typeof body.limits.maxBodyBytes !== 'number' ||
        typeof body.limits.requestTimeoutMs !== 'number' ||
        typeof body.limits.maxConcurrency !== 'number'
      ) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine health payload failed contract validation',
          { retryable: false, correlationId: corrId }
        );
      }

      return {
        result: {
          schemaVersion: 1,
          service: body.service,
          contractVersion: body.contractVersion,
          status: body.status,
          capabilities: {
            zip: body.capabilities.zip,
            extract: body.capabilities.extract,
            dlp: body.capabilities.dlp,
          },
          limits: {
            maxBodyBytes: body.limits.maxBodyBytes,
            requestTimeoutMs: body.limits.requestTimeoutMs,
            maxConcurrency: body.limits.maxConcurrency,
          },
        },
      };
    });
  }

  async buildZip(req: ZipBuildRequest): Promise<ZipBuildResult> {
    const corrId = sanitizeCorrelationId(req.correlationId);
    const limits = this.getZipTransportLimits();
    const rawBytes = estimateZipRawBytes(req.entries);
    if (limits.maxRawBytes !== null && rawBytes > limits.maxRawBytes) {
      throw new ContentEngineError(
        'LIMIT_EXCEEDED',
        413,
        `ZIP input (${rawBytes} raw bytes) exceeds Workers isolate inline serialization limit (${limits.maxRawBytes} bytes)`,
        { retryable: false, correlationId: corrId }
      );
    }
    const estimatedBytes = estimateZipRequestBytes(req);
    if (estimatedBytes > limits.maxBodyBytes) {
      throw new ContentEngineError(
        'LIMIT_EXCEEDED',
        413,
        `estimated ZIP request payload (${estimatedBytes} bytes) exceeds inline ZIP body limit (${limits.maxBodyBytes} bytes)`,
        { retryable: false, correlationId: corrId }
      );
    }
    const fetchFn = this.getFetchFn();

    const wirePayload = {
      schemaVersion: SCHEMA_VERSION,
      tenantId: req.tenantId,
      operationId: req.operationId,
      compression: req.compression,
      maxTotalBytes: req.maxTotalBytes,
      entries: req.entries.map((entry) => ({
        archivePath: entry.archivePath,
        sizeBytes: entry.data.byteLength,
        ...(entry.modifiedAt ? { modifiedAt: entry.modifiedAt.toISOString() } : {}),
        payloadBase64: bytesToBase64(entry.data),
      })),
    };

    return this.executeIsolated(corrId, async (signal) => {
      const response = await fetchFn(`${this.config.baseUrl}/v1/zip`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.internalToken}`,
          'content-type': 'application/json',
          'x-correlation-id': corrId,
        },
        body: JSON.stringify(wirePayload),
        signal,
      });

      if (!response.ok) {
        throw await this.mapErrorResponse(response, corrId);
      }

      const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
      if (!contentType.startsWith('application/zip')) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine ZIP response had unexpected content-type',
          { retryable: false, correlationId: corrId }
        );
      }

      const declaredSha = response.headers.get('x-content-sha256')?.trim().toLowerCase() ?? '';
      if (!HEX_64_RE.test(declaredSha)) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine ZIP response missing valid x-content-sha256 header',
          { retryable: false, correlationId: corrId }
        );
      }

      const archiveBytes = new Uint8Array(await response.arrayBuffer());
      const actualSha = await sha256Hex(archiveBytes);
      if (actualSha !== declaredSha) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine ZIP response failed SHA-256 integrity verification',
          { retryable: false, correlationId: corrId }
        );
      }

      const entryCountHeader = response.headers.get('x-zip-entry-count');
      const parsedEntryCount =
        entryCountHeader && /^\d+$/.test(entryCountHeader)
          ? Number.parseInt(entryCountHeader, 10)
          : req.entries.length;
      const uncompressedHeader = response.headers.get('x-zip-uncompressed-bytes');
      const uncompressedBytes =
        uncompressedHeader && /^\d+$/.test(uncompressedHeader)
          ? Number.parseInt(uncompressedHeader, 10)
          : null;

      return {
        result: {
          archiveBytes,
          archiveSha256: actualSha,
          entryCount: parsedEntryCount,
          uncompressedBytes,
          compression: response.headers.get('x-zip-compression'),
          operationId: response.headers.get('x-operation-id') ?? req.operationId,
        },
      };
    });
  }

  async extractText(req: ExtractTextRequest): Promise<ExtractTextResponse> {
    const corrId = sanitizeCorrelationId(req.correlationId);
    const fetchFn = this.getFetchFn();

    const expectedInputSha = await sha256Hex(req.bytes);
    const wirePayload = {
      schemaVersion: SCHEMA_VERSION,
      tenantId: req.tenantId,
      operationId: req.operationId,
      mimeType: req.mimeType,
      fileName: req.fileName,
      maxOutputChars: req.maxOutputChars,
      payloadBase64: bytesToBase64(req.bytes),
    };

    return this.executeIsolated(corrId, async (signal) => {
      const response = await fetchFn(`${this.config.baseUrl}/v1/extract`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.internalToken}`,
          'content-type': 'application/json',
          'x-correlation-id': corrId,
        },
        body: JSON.stringify(wirePayload),
        signal,
      });

      if (!response.ok) {
        throw await this.mapErrorResponse(response, corrId);
      }

      const body = await this.parseJsonBody(response, corrId);
      if (
        body.schemaVersion !== SCHEMA_VERSION ||
        body.operationId !== req.operationId ||
        typeof body.extractor !== 'string' ||
        typeof body.charCount !== 'number' ||
        !Number.isInteger(body.charCount) ||
        body.charCount < 0 ||
        typeof body.truncated !== 'boolean' ||
        typeof body.inputSha256 !== 'string' ||
        !HEX_64_RE.test(body.inputSha256) ||
        typeof body.excerpt !== 'string'
      ) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine extract response failed contract validation',
          { retryable: false, correlationId: corrId }
        );
      }
      if (body.inputSha256 !== expectedInputSha) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine extract response inputSha256 mismatch',
          { retryable: false, correlationId: corrId }
        );
      }

      return {
        result: {
          schemaVersion: 1,
          operationId: body.operationId,
          extractor: body.extractor,
          charCount: body.charCount,
          truncated: body.truncated,
          inputSha256: body.inputSha256,
          excerpt: body.excerpt,
        },
      };
    });
  }

  private async scanDlpBatch(req: DlpScanRequest, corrId: string): Promise<DlpScanResponse> {
    const fetchFn = this.getFetchFn();
    const expectedInputSha = await sha256Hex(new TextEncoder().encode(req.text));
    const wirePayload = {
      schemaVersion: SCHEMA_VERSION,
      tenantId: req.tenantId,
      operationId: req.operationId,
      classification: req.classification,
      profile: req.profile,
      text: req.text,
      rules: req.rules.map((r) => ({
        ruleId: r.ruleId,
        ruleName: r.ruleName,
        patternType: r.patternType,
        ...(r.patternType === 'custom_regex' && r.customPattern !== undefined
          ? { customPattern: r.customPattern }
          : {}),
        action: r.action,
      })),
    };

    return this.executeIsolated(corrId, async (signal) => {
      const response = await fetchFn(`${this.config.baseUrl}/v1/dlp/scan`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.internalToken}`,
          'content-type': 'application/json',
          'x-correlation-id': corrId,
        },
        body: JSON.stringify(wirePayload),
        signal,
      });

      if (!response.ok) {
        throw await this.mapErrorResponse(response, corrId);
      }

      const body = await this.parseJsonBody(response, corrId);
      if (
        body.schemaVersion !== SCHEMA_VERSION ||
        body.operationId !== req.operationId ||
        body.profile !== req.profile ||
        typeof body.outcome !== 'string' ||
        !VALID_OUTCOMES.has(body.outcome as DlpOutcome) ||
        typeof body.inputSha256 !== 'string' ||
        !HEX_64_RE.test(body.inputSha256) ||
        typeof body.matched !== 'boolean' ||
        !Array.isArray(body.findings)
      ) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine DLP response failed contract validation or downgraded profile',
          { retryable: false, correlationId: corrId }
        );
      }
      if (body.inputSha256 !== expectedInputSha) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine DLP response inputSha256 mismatch',
          { retryable: false, correlationId: corrId }
        );
      }

      if (req.profile === 'required' && body.outcome === 'uninspected') {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'required DLP profile cannot accept uninspected outcome',
          { retryable: false, correlationId: corrId }
        );
      }

      // Allowlist-project evidence only; never propagate unvalidated or raw PII fields.
      const findings: DlpRuleMatchEvidence[] = [];
      for (const item of body.findings) {
        if (
          !isPlainObject(item) ||
          typeof item.ruleId !== 'string' ||
          typeof item.ruleName !== 'string' ||
          typeof item.patternType !== 'string' ||
          !VALID_PATTERN_TYPES.has(item.patternType as DlpPatternType) ||
          typeof item.action !== 'string' ||
          !VALID_ACTIONS.has(item.action as DlpAction) ||
          typeof item.matchCount !== 'number' ||
          !Number.isInteger(item.matchCount) ||
          item.matchCount < 0
        ) {
          throw new ContentEngineError(
            'INVALID_RESPONSE',
            502,
            'content engine DLP finding item failed contract validation',
            { retryable: false, correlationId: corrId }
          );
        }

        findings.push({
          ruleId: item.ruleId,
          ruleName: item.ruleName,
          patternType: item.patternType as DlpPatternType,
          action: item.action as DlpAction,
          matchCount: item.matchCount,
        });
      }

      return {
        result: {
          schemaVersion: 1,
          operationId: body.operationId,
          profile: req.profile,
          outcome: body.outcome as DlpOutcome,
          inputSha256: body.inputSha256,
          matched: body.matched,
          findings,
        },
      };
    });
  }

  async scanDlp(req: DlpScanRequest): Promise<DlpScanResponse> {
    const corrId = sanitizeCorrelationId(req.correlationId);

    if (req.profile === 'not-required') {
      const inputSha256 = await sha256Hex(new TextEncoder().encode(req.text));
      return {
        schemaVersion: 1,
        operationId: req.operationId,
        profile: 'not-required',
        outcome: 'uninspected',
        inputSha256,
        matched: false,
        findings: [],
      };
    }

    if (req.rules.length <= MAX_DLP_RULES_PER_BATCH) {
      return this.scanDlpBatch(req, corrId);
    }

    const allFindings: DlpRuleMatchEvidence[] = [];
    const outcomePriority: Record<DlpOutcome, number> = {
      allow: 0,
      uninspected: 1,
      alert: 2,
      escalate: 3,
      blocked: 4,
    };
    let aggregateOutcome: DlpOutcome = 'allow';
    let inputSha256: string | null = null;
    let anyMatched = false;

    for (let offset = 0, batchIdx = 0; offset < req.rules.length; offset += MAX_DLP_RULES_PER_BATCH, batchIdx += 1) {
      const ruleBatch = req.rules.slice(offset, offset + MAX_DLP_RULES_PER_BATCH);
      const suffix = `-b${batchIdx + 1}`;
      const batchOperationId = `${req.operationId.slice(0, Math.max(1, 128 - suffix.length))}${suffix}`;
      const res = await this.scanDlpBatch(
        {
          ...req,
          operationId: batchOperationId,
          rules: ruleBatch,
        },
        corrId
      );
      if (inputSha256 === null) {
        inputSha256 = res.inputSha256;
      } else if (res.inputSha256 !== inputSha256) {
        throw new ContentEngineError(
          'INVALID_RESPONSE',
          502,
          'content engine DLP batch responses reported inconsistent inputSha256',
          { retryable: false, correlationId: corrId }
        );
      }
      if (res.matched) {
        anyMatched = true;
      }
      allFindings.push(...res.findings);
      if (outcomePriority[res.outcome] > outcomePriority[aggregateOutcome]) {
        aggregateOutcome = res.outcome;
      }
    }

    return {
      schemaVersion: 1,
      operationId: req.operationId,
      profile: req.profile,
      outcome: aggregateOutcome,
      inputSha256: inputSha256 ?? (await sha256Hex(new TextEncoder().encode(req.text))),
      matched: anyMatched || allFindings.length > 0,
      findings: allFindings,
    };
  }
}

export function getContentEngineClient(env: ContentEngineEnvLike): ContentEngineClient {
  const config = parseContentEngineConfig(env);
  if (!config) {
    throw new ContentEngineError(
      'NOT_CONFIGURED',
      503,
      'content engine is not configured'
    );
  }

  const cacheKey = [
    config.baseUrl,
    config.timeoutMs,
    config.maxBodyBytes,
    config.maxConcurrency,
    config.circuitFailureThreshold,
    config.circuitResetMs,
  ].join('|');

  let client = cachedClients.get(cacheKey);
  if (!client) {
    client = new ContentEngineClient(config);
    cachedClients.set(cacheKey, client);
  } else {
    client.updateInternalToken(config.internalToken);
  }
  return client;
}

export async function scanDlpWithProfile(
  env: ContentEngineEnvLike,
  req: DlpScanRequest
): Promise<DlpProfileExecutionResult> {
  if (req.profile === 'not-required') {
    const inputSha256 = await sha256Hex(new TextEncoder().encode(req.text));
    return {
      ok: true,
      degraded: false,
      response: {
        schemaVersion: 1,
        operationId: req.operationId,
        profile: 'not-required',
        outcome: 'uninspected',
        inputSha256,
        matched: false,
        findings: [],
      },
    };
  }

  try {
    const client = getContentEngineClient(env);
    const response = await client.scanDlp(req);
    return { ok: true, degraded: false, response };
  } catch (err) {
    const normalized =
      err instanceof ContentEngineError
        ? err
        : new ContentEngineError('UNAVAILABLE', 503, 'content engine unavailable', {
            retryable: true,
            correlationId: req.correlationId,
          });

    if (req.profile === 'required') {
      throw normalized;
    }

    return {
      ok: false,
      degraded: true,
      errorCode: normalized.code,
      message: normalized.message,
    };
  }
}

export function resetContentEngineClientsForTests(): void {
  cachedClients.clear();
}

export function setContentEngineFetchForTests(fetchFn: typeof fetch | null): void {
  globalTestFetchOverride = fetchFn;
}
