export const FILES_NOTE_SUFFIX = '.nobita.json';
export const FILES_NOTE_MIME_TYPE = 'application/vnd.files.nobita+json';

export type FilesNoteFileLike = {
  name: string;
  extension?: string | null;
  mime_type?: string | null;
};

/**
 * Returns true if a Files item should open in `<nobita-editor>` (`Files Notes`)
 * rather than Collabora/WOPI or the binary/watermark previewer.
 */
export function isNobitaNoteFile(file: FilesNoteFileLike): boolean {
  if (file.mime_type === FILES_NOTE_MIME_TYPE) {
    return true;
  }
  const lower = file.name.toLowerCase();
  if (lower.endsWith(FILES_NOTE_SUFFIX)) {
    return true;
  }
  return (file.extension ?? '').toLowerCase() === 'nobita.json';
}

/**
 * Normalizes a user-supplied note name so it ends with `.nobita.json`.
 */
export function normalizeNoteFileName(rawName: string): string {
  const trimmed = rawName.trim();
  if (!trimmed) return '';
  return trimmed.toLowerCase().endsWith(FILES_NOTE_SUFFIX)
    ? trimmed
    : `${trimmed}${FILES_NOTE_SUFFIX}`;
}

const SAME_ORIGIN_ATTACHMENT_RE =
  /^\/api\/notes\/([^/]+)\/attachments\/([A-Za-z0-9-]+)$/;

/**
 * Strict media policy for `<nobita-editor>`: only allows same-origin attachment
 * URLs bound to the active `fileId`, rejecting `javascript:`, `data:`, `blob:`,
 * protocol-relative `//`, and external origins (`AC-35`).
 */
export function sanitizeFilesNoteMediaUrl(
  rawUrl: string,
  boundFileId: string
): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f?#\\]/.test(trimmed)) {
    return null;
  }

  let candidatePath = trimmed;
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    if (typeof location === 'undefined') {
      return null;
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.origin !== location.origin || parsed.search || parsed.hash) {
        return null;
      }
      candidatePath = parsed.pathname;
    } catch {
      return null;
    }
  } else if (trimmed.startsWith('//')) {
    return null;
  }

  const match = SAME_ORIGIN_ATTACHMENT_RE.exec(candidatePath);
  if (!match) {
    return null;
  }
  const matchedFileId = decodeURIComponent(match[1] ?? '');
  if (matchedFileId !== boundFileId) {
    return null;
  }
  return `/api/notes/${encodeURIComponent(boundFileId)}/attachments/${match[2]}`;
}
