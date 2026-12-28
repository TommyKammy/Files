import type { FileVersionItem, FileVersionListResponse } from '@/types/files';
import { apiFetch } from './core';

/** Raw snake_case file row returned by the restore endpoint. */
export type ApiFileRecord = Record<string, unknown>;

export interface FileVersionContentGrant {
  url: string;
  expiresAt?: string;
  disposition?: 'inline' | 'attachment';
  safeRenderMode?: 'source_text' | 'standard';
  requireWatermark: boolean;
  watermarkText: string | null;
  versionId?: string;
  versionNum?: number;
}

export interface FileVersionRestoreResponse {
  ok: boolean;
  file: ApiFileRecord;
  version: FileVersionItem | null;
  restoredFromVersionId: string;
  restoredFromVersionNum: number;
}

/**
 * Normalizes both Edge/D1 (`{ id, versionNum }`) and Enterprise OLTP
 * (`{ versionId, versionNum }`) version list responses into `FileVersionListResponse`.
 */
export function normalizeFileVersionListResponse(
  raw: Record<string, unknown>
): FileVersionListResponse {
  const rawVersions = Array.isArray(raw.versions) ? raw.versions : [];
  const versions: FileVersionItem[] = rawVersions.map((entry) => {
    const r = (entry ?? {}) as Record<string, unknown>;
    const id =
      typeof r.id === 'string' && r.id.length > 0
        ? r.id
        : typeof r.versionId === 'string'
          ? r.versionId
          : '';
    const versionNum = Number(r.versionNum ?? r.version_num ?? 0);
    return {
      ...(r as unknown as FileVersionItem),
      id,
      versionNum,
    };
  });
  return {
    versions,
    nextCursor: typeof raw.nextCursor === 'string' ? raw.nextCursor : null,
    hasMore: Boolean(raw.hasMore),
  };
}

/** GET /api/files/:id/versions — newest first, keyset paginated. */
export async function listFileVersions(
  fileId: string,
  options: { limit?: number; cursor?: string | null; signal?: AbortSignal } = {}
): Promise<FileVersionListResponse> {
  const params = new URLSearchParams();
  if (options.limit !== undefined) params.set('limit', String(options.limit));
  if (options.cursor) params.set('cursor', options.cursor);
  const suffix = params.toString() ? `?${params.toString()}` : '';
  const raw = await apiFetch<Record<string, unknown>>(
    `/api/files/${encodeURIComponent(fileId)}/versions${suffix}`,
    { signal: options.signal }
  );
  return normalizeFileVersionListResponse(raw);
}

/** GET /api/files/:id/versions/:versionId/content-url — DLP-equivalent signed URL. */
export function getFileVersionContentUrl(
  fileId: string,
  versionId: string,
  intent: 'preview' | 'download'
): Promise<FileVersionContentGrant> {
  return apiFetch(
    `/api/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(
      versionId
    )}/content-url?intent=${intent}`
  );
}

/** POST /api/files/:id/versions/:versionId/restore — append a new CoW version. */
export function restoreFileVersion(
  fileId: string,
  versionId: string,
  expectedVersion?: number
): Promise<FileVersionRestoreResponse> {
  return apiFetch(
    `/api/files/${encodeURIComponent(fileId)}/versions/${encodeURIComponent(
      versionId
    )}/restore`,
    {
      method: 'POST',
      body: JSON.stringify(
        expectedVersion !== undefined ? { expectedVersion } : {}
      ),
    }
  );
}
