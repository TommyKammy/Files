import {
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
  const res = await client.buildZip({
    tenantId: input.tenantId,
    operationId: input.operationId,
    compression: 'deflate',
    maxTotalBytes: input.maxTotalBytes,
    entries: input.entries.map((entry) => ({
      archivePath: entry.path,
      data: entry.data,
      modifiedAt: entry.lastModified,
    })),
    correlationId: input.correlationId,
  });

  return {
    archiveBytes: res.archiveBytes,
    archiveSha256: res.archiveSha256,
    usedEngine: true,
  };
}
