import crypto from 'node:crypto';
import type { SyncContentInspector } from './sync-repository.js';

const SCHEMA_VERSION = 1;
const MIN_INTERNAL_TOKEN_BYTES = 32;
const DEFAULT_CONTENT_ENGINE_TIMEOUT_MS = 10_000;
// Must stay within `files-content-engine` v1 contract limits (`contracts/src/lib.rs`).
const MAX_EXTRACT_OUTPUT_CHARS = 1_000_000;
const MAX_DLP_RULES_PER_BATCH = 50;
const HEX_64_RE = /^[0-9a-f]{64}$/;

const PLAIN_TEXT_MIMES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
  'application/vnd.files.nobita+json',
]);

const EXTRACTOR_SUPPORTED_MIMES = new Set([
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

const VALID_DLP_OUTCOMES = new Set(['allow', 'alert', 'escalate', 'blocked', 'uninspected']);

export interface ContentEngineSyncInspectorConfig {
  baseUrl: string;
  internalToken: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function normalizeBaseMime(mimeType: string): string {
  return (mimeType.split(';')[0] ?? '').trim().toLowerCase();
}

function validateBaseUrl(rawBaseUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawBaseUrl);
  } catch {
    throw new Error('CONTENT_ENGINE_BASE_URL must be a valid http or https URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('CONTENT_ENGINE_BASE_URL must use http or https');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('CONTENT_ENGINE_BASE_URL must not contain credentials, query, or hash');
  }
  return parsed.toString().replace(/\/+$/, '');
}

function validateInternalToken(token: string): string {
  if (/[\u0000-\u001f\u007f\s]/.test(token)) {
    throw new Error(
      'CONTENT_ENGINE_INTERNAL_TOKEN must contain only printable ASCII characters without whitespace'
    );
  }
  if (Buffer.byteLength(token, 'utf8') < MIN_INTERNAL_TOKEN_BYTES) {
    throw new Error(
      `CONTENT_ENGINE_INTERNAL_TOKEN must be at least ${MIN_INTERNAL_TOKEN_BYTES} bytes`
    );
  }
  return token;
}

const DOCUMENT_EXTENSIONS = ['.pdf', '.docx', '.xlsx', '.pptx'];
// Reject lookaheads (`(?=`, `(?!`), lookbehinds (`(?<=`, `(?<!`), and backreferences (`\1`–`\9`)
// while permitting Rust-supported named capture groups (`(?<name>...)`) and inline flags (`(?i)`).
const UNSUPPORTED_RUST_REGEX_RE = /\(\?(?:[=!]|<[=!])|\\[1-9]/;

function hasBinaryOrDocumentMagicOrExt(bytes: Uint8Array, fileName: string): boolean {
  const lowerName = fileName.trim().toLowerCase();
  if (DOCUMENT_EXTENSIONS.some((ext) => lowerName.endsWith(ext))) {
    return true;
  }
  if (bytes.byteLength >= 5) {
    // %PDF-
    if (
      bytes[0] === 0x25 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x44 &&
      bytes[3] === 0x46 &&
      bytes[4] === 0x2d
    ) {
      return true;
    }
    // GIF87a / GIF89a
    if (
      bytes.byteLength >= 6 &&
      bytes[0] === 0x47 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x38 &&
      (bytes[4] === 0x37 || bytes[4] === 0x39) &&
      bytes[5] === 0x61
    ) {
      return true;
    }
  }
  if (bytes.byteLength >= 4) {
    // PK\x03\x04 (ZIP / OOXML)
    if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
      return true;
    }
    // PNG
    if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
      return true;
    }
    // ELF
    if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
      return true;
    }
  }
  // JPEG
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return true;
  }
  // PE (MZ)
  if (bytes.byteLength >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return true;
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

class ContentEngineHttpError extends Error {
  readonly status: number;

  constructor(status: number, endpointPath: string) {
    super(`content engine ${endpointPath} returned HTTP ${status}`);
    this.name = 'ContentEngineHttpError';
    this.status = status;
  }
}

/**
 * Production `SyncContentInspector` backed by the Rust Content Engine HTTP v1
 * `/v1/extract` and `/v1/dlp/scan` endpoints (`SEC-10` / `SEC-12`).
 * Always fails closed: infrastructure/transport/contract failures throw (503
 * `CONTENT_INSPECTION_UNAVAILABLE`), while permanent per-file format/size/truncation
 * refusals return `{ allowed: false, code }` (403) so uninspected bytes are never
 * delivered and sync clients can defer the individual file without stalling the root.
 */
export function createContentEngineSyncInspector(
  config: ContentEngineSyncInspectorConfig
): SyncContentInspector {
  const baseUrl = validateBaseUrl(config.baseUrl);
  const internalToken = validateInternalToken(config.internalToken);
  const timeoutMs = Math.max(500, Math.floor(config.timeoutMs ?? DEFAULT_CONTENT_ENGINE_TIMEOUT_MS));
  const fetchFn = config.fetchFn ?? fetch;

  const postJson = async (
    endpointPath: string,
    payload: Record<string, unknown>,
    correlationId: string
  ): Promise<Record<string, unknown>> => {
    const response = await fetchFn(`${baseUrl}${endpointPath}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${internalToken}`,
        'content-type': 'application/json',
        'x-correlation-id': correlationId,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      throw new ContentEngineHttpError(response.status, endpointPath);
    }
    const parsed: unknown = await response.json();
    if (!isPlainObject(parsed)) {
      throw new Error(`content engine ${endpointPath} returned non-object JSON`);
    }
    return parsed;
  };

  return {
    async inspect(input) {
      const operationId = crypto.randomUUID();
      const baseMime = normalizeBaseMime(input.mimeType);

      let text: string;
      if (PLAIN_TEXT_MIMES.has(baseMime) || baseMime.startsWith('text/')) {
        if (hasBinaryOrDocumentMagicOrExt(input.bytes, input.fileName)) {
          return {
            allowed: false,
            code: 'DLP_UNSUPPORTED_FORMAT',
            message: 'Declared text MIME mismatches binary or document payload; sync delivery refused',
          };
        }
        try {
          text = new TextDecoder('utf-8', { fatal: true }).decode(input.bytes);
        } catch {
          return {
            allowed: false,
            code: 'DLP_UNSUPPORTED_FORMAT',
            message: 'Text file contains invalid UTF-8 bytes and cannot complete required DLP inspection',
          };
        }
      } else if (EXTRACTOR_SUPPORTED_MIMES.has(baseMime)) {
        if (input.bytes.byteLength === 0) {
          return {
            allowed: false,
            code: 'DLP_UNSUPPORTED_FORMAT',
            message: 'Empty document cannot complete required DLP inspection; sync delivery refused',
          };
        }
        const expectedInputSha = sha256Hex(input.bytes);
        let extractBody: Record<string, unknown>;
        try {
          extractBody = await postJson(
            '/v1/extract',
            {
              schemaVersion: SCHEMA_VERSION,
              tenantId: input.tenantId,
              operationId,
              mimeType: baseMime,
              fileName: input.fileName,
              maxOutputChars: MAX_EXTRACT_OUTPUT_CHARS,
              payloadBase64: Buffer.from(
                input.bytes.buffer,
                input.bytes.byteOffset,
                input.bytes.byteLength
              ).toString('base64'),
            },
            operationId
          );
        } catch (err) {
          if (
            err instanceof ContentEngineHttpError &&
            (err.status === 400 || err.status === 413 || err.status === 422)
          ) {
            return {
              allowed: false,
              code: err.status === 413 ? 'DLP_INSPECTION_LIMIT_EXCEEDED' : 'DLP_UNSUPPORTED_FORMAT',
              message:
                err.status === 413
                  ? 'File exceeds required content extraction size limit; sync delivery refused'
                  : err.status === 400
                    ? 'Malformed document could not be extracted for required DLP inspection; sync delivery refused'
                    : 'File could not be extracted for required DLP inspection; sync delivery refused',
            };
          }
          throw err;
        }
        if (
          extractBody.schemaVersion !== SCHEMA_VERSION ||
          extractBody.operationId !== operationId ||
          typeof extractBody.truncated !== 'boolean' ||
          typeof extractBody.inputSha256 !== 'string' ||
          !HEX_64_RE.test(extractBody.inputSha256) ||
          extractBody.inputSha256 !== expectedInputSha ||
          typeof extractBody.excerpt !== 'string'
        ) {
          throw new Error('content engine /v1/extract response failed contract validation');
        }
        if (extractBody.truncated) {
          return {
            allowed: false,
            code: 'DLP_INSPECTION_TRUNCATED',
            message: 'Extracted text was truncated; refusing incomplete required DLP inspection',
          };
        }
        text = extractBody.excerpt;
      } else {
        return {
          allowed: false,
          code: 'DLP_UNSUPPORTED_FORMAT',
          message: `Unsupported MIME type "${baseMime || 'unknown'}" for required DLP inspection`,
        };
      }

      const rules: Array<{
        ruleId: string;
        ruleName: string;
        patternType:
          | 'builtin_credit_card'
          | 'builtin_mynumber'
          | 'builtin_email_bulk'
          | 'custom_regex';
        customPattern?: string;
        action: 'alert' | 'escalate_confidential';
      }> = [
        {
          ruleId: 'builtin-credit-card',
          ruleName: 'Credit Card (Luhn)',
          patternType: 'builtin_credit_card',
          action: 'escalate_confidential',
        },
        {
          ruleId: 'builtin-mynumber',
          ruleName: 'MyNumber (Mod-11)',
          patternType: 'builtin_mynumber',
          action: 'escalate_confidential',
        },
        {
          ruleId: 'builtin-email-bulk',
          ruleName: 'Bulk Email Addresses',
          patternType: 'builtin_email_bulk',
          action: 'alert',
        },
      ];

      for (const rule of input.dlpRules) {
        const isBlocking = rule.action === 'block' || rule.action === 'quarantine';
        // Validate against the Rust `regex` dialect safety guard only; do NOT reject valid
        // Rust syntax (such as inline flags `(?i)secret`) via JavaScript's `new RegExp`.
        // Full dialect validation happens authoritatively in Rust `/v1/dlp/scan`.
        const validRegex =
          rule.pattern.trim().length > 0 &&
          rule.pattern.length <= 120 &&
          !UNSUPPORTED_RUST_REGEX_RE.test(rule.pattern);
        if (!validRegex) {
          if (isBlocking) {
            return {
              allowed: false,
              code: 'DLP_UNSUPPORTED_RULE',
              message: `Unsupported blocking DLP rule ${rule.id}`,
            };
          }
          continue;
        }
        rules.push({
          ruleId: rule.id,
          ruleName: (rule.name.trim() || rule.id).slice(0, 128),
          patternType: 'custom_regex',
          customPattern: rule.pattern,
          action: isBlocking ? 'escalate_confidential' : 'alert',
        });
      }

      const expectedTextSha = sha256Hex(Buffer.from(text, 'utf8'));
      for (
        let offset = 0, batchIdx = 0;
        offset < rules.length;
        offset += MAX_DLP_RULES_PER_BATCH, batchIdx += 1
      ) {
        const batchRules = rules.slice(offset, offset + MAX_DLP_RULES_PER_BATCH);
        const batchOpId =
          rules.length <= MAX_DLP_RULES_PER_BATCH ? operationId : `${operationId}-b${batchIdx + 1}`;
        let scanBody: Record<string, unknown>;
        try {
          scanBody = await postJson(
            '/v1/dlp/scan',
            {
              schemaVersion: SCHEMA_VERSION,
              tenantId: input.tenantId,
              operationId: batchOpId,
              classification: input.classification,
              profile: 'required',
              text,
              rules: batchRules,
            },
            operationId
          );
        } catch (err) {
          if (err instanceof ContentEngineHttpError && err.status === 413) {
            return {
              allowed: false,
              code: 'DLP_INSPECTION_LIMIT_EXCEEDED',
              message: 'File text exceeds required DLP scan limit; sync delivery refused',
            };
          }
          if (err instanceof ContentEngineHttpError && err.status === 400) {
            return {
              allowed: false,
              code: 'DLP_UNSUPPORTED_RULE',
              message: 'Custom DLP rule rejected by content engine regex validator',
            };
          }
          throw err;
        }
        if (
          scanBody.schemaVersion !== SCHEMA_VERSION ||
          scanBody.operationId !== batchOpId ||
          scanBody.profile !== 'required' ||
          typeof scanBody.outcome !== 'string' ||
          !VALID_DLP_OUTCOMES.has(scanBody.outcome) ||
          scanBody.outcome === 'uninspected' ||
          typeof scanBody.inputSha256 !== 'string' ||
          !HEX_64_RE.test(scanBody.inputSha256) ||
          scanBody.inputSha256 !== expectedTextSha ||
          typeof scanBody.matched !== 'boolean' ||
          !Array.isArray(scanBody.findings)
        ) {
          throw new Error('content engine /v1/dlp/scan response failed contract validation');
        }
        if (scanBody.outcome === 'blocked' || scanBody.outcome === 'escalate') {
          return {
            allowed: false,
            code: 'DLP_BLOCKED',
            message: 'File blocked by required content inspection policy',
          };
        }
      }

      return { allowed: true };
    },
  };
}

/**
 * Constructs a `SyncContentInspector` from startup environment variables
 * (`CONTENT_ENGINE_BASE_URL`, `CONTENT_ENGINE_INTERNAL_TOKEN`, optional
 * `CONTENT_ENGINE_TIMEOUT_MS`). Returns `undefined` when unconfigured so
 * required sync inspection remains fail-closed (`503 CONTENT_INSPECTION_UNAVAILABLE`),
 * and fails startup on partial or invalid configuration.
 */
export function createSyncContentInspectorFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  fetchFn?: typeof fetch
): SyncContentInspector | undefined {
  const baseUrl = env.CONTENT_ENGINE_BASE_URL?.trim();
  const internalToken = env.CONTENT_ENGINE_INTERNAL_TOKEN;
  if (!baseUrl && !internalToken) {
    return undefined;
  }
  if (!baseUrl || !internalToken) {
    throw new Error(
      'Partial content engine configuration: CONTENT_ENGINE_BASE_URL and CONTENT_ENGINE_INTERNAL_TOKEN must both be set together'
    );
  }
  const timeoutRaw = env.CONTENT_ENGINE_TIMEOUT_MS?.trim();
  let timeoutMs = DEFAULT_CONTENT_ENGINE_TIMEOUT_MS;
  if (timeoutRaw) {
    const parsed = Number.parseInt(timeoutRaw, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 500) {
      throw new Error(`Invalid CONTENT_ENGINE_TIMEOUT_MS: ${timeoutRaw}`);
    }
    timeoutMs = parsed;
  }
  return createContentEngineSyncInspector({
    baseUrl,
    internalToken,
    timeoutMs,
    fetchFn,
  });
}
