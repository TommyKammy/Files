import {
  ContentEngineError,
  estimateZipRawBytes,
  estimateZipRequestBytes,
  getContentEngineClient,
  resolveContentEngineZipMode,
  type ContentEngineEnvLike,
} from './content-engine-client';
import { buildZipArchive, type ZipEntryInput } from './zip-builder';

export const CONTENT_ENGINE_MAX_ARCHIVE_PATH_LEN = 8192;

export function normalizeEngineArchivePath(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, '/');
  if (/^[A-Za-z]:/.test(normalized)) {
    return `${normalized[0]}_${normalized.slice(2)}`;
  }
  return normalized;
}

export interface AdapterZipBuildInput {
  tenantId: string;
  operationId: string;
  entries: ZipEntryInput[];
  maxTotalBytes: number;
  correlationId?: string;
}

export interface AdapterZipBuildOutput {
  archiveBytes: Uint8Array;
  archiveSha256: string | null;
  usedEngine: boolean;
}

/**
 * Build a ZIP archive via Rust `files-content-engine` (`DEFLATE`) when enabled or required,
 * failing closed with `ContentEngineError` without silently falling back to TS `buildZipArchive`.
 */
export async function buildZipArchiveWithAdapter(
  env: ContentEngineEnvLike,
  input: AdapterZipBuildInput
): Promise<AdapterZipBuildOutput> {
  const mode = resolveContentEngineZipMode(env.CONTENT_ENGINE_ZIP_MODE);

  if (mode === 'disabled') {
    return {
      archiveBytes: buildZipArchive(input.entries),
      archiveSha256: null,
      usedEngine: false,
    };
  }

  const hasBaseUrl = Boolean(env.CONTENT_ENGINE_BASE_URL?.trim());
  if (mode === 'auto' && !hasBaseUrl) {
    return {
      archiveBytes: buildZipArchive(input.entries),
      archiveSha256: null,
      usedEngine: false,
    };
  }

  const client = getContentEngineClient(env);
  const zipRequest = {
    tenantId: input.tenantId,
    operationId: input.operationId,
    compression: 'deflate' as const,
    maxTotalBytes: input.maxTotalBytes,
    entries: input.entries.map((entry) => ({
      archivePath: normalizeEngineArchivePath(entry.path),
      data: entry.data,
      modifiedAt: entry.lastModified,
    })),
    correlationId: input.correlationId,
  };

  const limits = client.getZipTransportLimits();
  const rawBytes = estimateZipRawBytes(zipRequest.entries);
  const estimatedBytes = estimateZipRequestBytes(zipRequest);
  const hasOversizedArchivePath = zipRequest.entries.some(
    (entry) => [...entry.archivePath].length > CONTENT_ENGINE_MAX_ARCHIVE_PATH_LEN
  );
  const exceedsLimit =
    (limits.maxRawBytes !== null && rawBytes > limits.maxRawBytes) ||
    estimatedBytes > limits.maxBodyBytes;

  if (exceedsLimit || (mode === 'auto' && hasOversizedArchivePath)) {
    if (mode === 'auto') {
      return {
        archiveBytes: buildZipArchive(input.entries),
        archiveSha256: null,
        usedEngine: false,
      };
    }
    throw new ContentEngineError(
      'LIMIT_EXCEEDED',
      413,
      `ZIP serialization exceeds inline transport limit (raw=${rawBytes}, estimatedBody=${estimatedBytes}, maxBody=${limits.maxBodyBytes}, maxRaw=${limits.maxRawBytes ?? 'unbounded'})`,
      { retryable: false, correlationId: zipRequest.correlationId }
    );
  }

  const res = await client.buildZip(zipRequest);

  return {
    archiveBytes: res.archiveBytes,
    archiveSha256: res.archiveSha256,
    usedEngine: true,
  };
}
