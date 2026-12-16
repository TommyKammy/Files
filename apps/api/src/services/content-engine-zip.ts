import {
  ContentEngineError,
  estimateZipRequestBytes,
  getContentEngineClient,
  resolveContentEngineZipMode,
  type ContentEngineEnvLike,
} from './content-engine-client';
import { buildZipArchive, type ZipEntryInput } from './zip-builder';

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
      archivePath: entry.path,
      data: entry.data,
      modifiedAt: entry.lastModified,
    })),
    correlationId: input.correlationId,
  };

  const estimatedBytes = estimateZipRequestBytes(zipRequest);
  if (estimatedBytes > client.getMaxBodyBytes()) {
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
      `estimated ZIP request payload (${estimatedBytes} bytes) exceeds CONTENT_ENGINE_MAX_BODY_BYTES (${client.getMaxBodyBytes()})`,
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
