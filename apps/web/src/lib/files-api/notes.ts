import type { Doc } from '@nobita/core';
import { ApiClientError, apiFetch } from './core';
import { createIdempotencyKey } from './sharing';
import type { Capability, FileItem, ResourceRole } from '@/types/files';

export interface FilesNoteRecord {
  fileId: string;
  docSchemaVersion: number;
  currentVersionNum: number;
  doc: Doc | Record<string, unknown>;
  contentSha256?: string;
  sizeBytes: number;
  unsupportedVersion: boolean;
  rawBytesPreserved: boolean;
  updatedBy: string;
  updatedAt: string;
}

export interface FilesNotePermissions {
  effectiveRole: ResourceRole | null;
  capabilities: Capability[];
  canEdit: boolean;
  canUploadAttachment: boolean;
  canDelete: boolean;
}

export interface FilesNoteResponse {
  file: FileItem;
  note: FilesNoteRecord;
  permissions: FilesNotePermissions;
  requireWatermark?: boolean;
  watermarkText?: string | null;
}

export interface NoteConflictDetails {
  currentVersionNum: number;
  currentDoc: Doc | Record<string, unknown> | null;
  currentUpdatedAt: string | null;
}

export interface NoteAttachmentUploadResponse {
  attachmentId: string;
  fileId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  url: string;
}

export function createFilesNote(params: {
  folderId: string;
  name: string;
  doc?: Doc;
}): Promise<FilesNoteResponse> {
  return apiFetch<FilesNoteResponse>('/api/notes', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export function getFilesNote(
  fileId: string,
  options?: { signal?: AbortSignal }
): Promise<FilesNoteResponse> {
  return apiFetch<FilesNoteResponse>(
    `/api/notes/${encodeURIComponent(fileId)}`,
    { signal: options?.signal }
  );
}

export function saveFilesNote(
  fileId: string,
  params: { doc: Doc; expectedVersion?: number },
  options?: { signal?: AbortSignal }
): Promise<FilesNoteResponse> {
  return apiFetch<FilesNoteResponse>(
    `/api/notes/${encodeURIComponent(fileId)}`,
    {
      method: 'PUT',
      body: JSON.stringify(params),
      signal: options?.signal,
    }
  );
}

export function uploadNoteAttachment(
  fileId: string,
  file: File,
  options?: { signal?: AbortSignal; idempotencyKey?: string }
): Promise<NoteAttachmentUploadResponse> {
  const formData = new FormData();
  formData.append('file', file);
  const idempotencyKey = options?.idempotencyKey ?? createIdempotencyKey();
  return apiFetch<NoteAttachmentUploadResponse>(
    `/api/notes/${encodeURIComponent(fileId)}/attachments`,
    {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: formData,
      signal: options?.signal,
    }
  );
}

export function extractNoteConflict(err: unknown): NoteConflictDetails | null {
  if (!(err instanceof ApiClientError) || err.status !== 409) {
    return null;
  }
  if (err.code !== 'VERSION_CONFLICT') {
    return null;
  }
  const details = err.details ?? {};
  const currentVersionNum =
    typeof details.currentVersionNum === 'number'
      ? details.currentVersionNum
      : 0;
  const currentDoc =
    details.currentDoc &&
    typeof details.currentDoc === 'object' &&
    !Array.isArray(details.currentDoc)
      ? (details.currentDoc as Record<string, unknown>)
      : null;
  const currentUpdatedAt =
    typeof details.currentUpdatedAt === 'string'
      ? details.currentUpdatedAt
      : null;

  return {
    currentVersionNum,
    currentDoc,
    currentUpdatedAt,
  };
}
