import crypto from 'node:crypto';
import {
  blocksToMarkdown,
  createBlock,
  createDoc,
  parseDoc,
  safeHref,
  type Block,
  type Doc,
} from '@nobita/core';

export const FILES_NOTE_SUFFIX = '.nobita.json';
export const FILES_NOTE_MIME_TYPE = 'application/vnd.files.nobita+json';
export const SUPPORTED_NOTE_DOC_VERSION = 1;
export const MAX_NOTE_DOC_BYTES = 2 * 1024 * 1024; // 2 MiB closed document cap
export const MAX_NOTE_BLOCKS = 2000;
export const MAX_NOTE_DEPTH = 16;
export const MAX_NOTE_EXCERPT_CHARS = 4000;
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB per note image attachment

export const ALLOWED_ATTACHMENT_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

const NOTE_ATTACHMENT_URL_RE =
  /^\/(?:api|v1\/oltp)\/notes\/([A-Za-z0-9-]+)\/attachments\/([A-Za-z0-9-]+)$/;

export class NoteValidationError extends Error {
  constructor(
    public readonly status: 400 | 413 | 415 | 422,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'NoteValidationError';
  }
}

export interface ValidatedNoteDocument {
  doc: Doc;
  serializedJson: string;
  sizeBytes: number;
  contentSha256: string;
  plainTextExcerpt: string;
}

/**
 * Normalizes a Files Note name so it always ends with `.nobita.json`
 * and rejects path traversal or control characters.
 */
export function normalizeNoteFileName(rawName: unknown): string {
  if (typeof rawName !== 'string') {
    throw new NoteValidationError(400, 'INVALID_NAME', 'Note name must be a string');
  }
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 255) {
    throw new NoteValidationError(
      400,
      'INVALID_NAME',
      'Note name must be 1..255 characters'
    );
  }
  if (
    trimmed === '.' ||
    trimmed === '..' ||
    /[/\\\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    throw new NoteValidationError(
      400,
      'INVALID_NAME',
      'Note name contains invalid characters'
    );
  }
  const normalized = trimmed.toLowerCase().endsWith(FILES_NOTE_SUFFIX)
    ? trimmed
    : `${trimmed}${FILES_NOTE_SUFFIX}`;
  if (normalized.length > 255) {
    throw new NoteValidationError(
      400,
      'INVALID_NAME',
      'Note name exceeds 255 characters after extension normalization'
    );
  }
  return normalized;
}

export function deriveTitleFromNoteFileName(fileName: string): string {
  if (fileName.toLowerCase().endsWith(FILES_NOTE_SUFFIX)) {
    return fileName.slice(0, -FILES_NOTE_SUFFIX.length) || '無題のノート';
  }
  return fileName;
}

export function createInitialNoteDoc(title: string, docId?: string): Doc {
  return createDoc({
    ...(docId ? { id: docId } : {}),
    title,
    blocks: [createBlock('paragraph', { text: '' })],
  });
}

/**
 * Validates that a link href cannot execute script or leak protocol-relative URLs.
 */
export function isAllowedNoteLinkHref(rawHref: string): boolean {
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.startsWith('//')) {
    return false;
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    return false;
  }
  const safe = safeHref(trimmed);
  if (!safe) {
    return false;
  }
  if (
    safe.startsWith('#') ||
    safe.startsWith('/') ||
    safe.startsWith('./') ||
    safe.startsWith('../')
  ) {
    return !safe.startsWith('//');
  }
  try {
    const parsed = new URL(safe);
    return (
      parsed.protocol === 'https:' ||
      parsed.protocol === 'http:' ||
      parsed.protocol === 'mailto:'
    );
  } catch {
    return false;
  }
}

/**
 * Validates that embedded media/attachment URLs point strictly to this host's
 * authenticated note attachment endpoint (and the same `fileId` when bound).
 */
export function isAllowedNoteMediaUrl(rawUrl: string, boundFileId?: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f?#\\]/.test(trimmed)) {
    return false;
  }
  const match = NOTE_ATTACHMENT_URL_RE.exec(trimmed);
  if (!match) {
    return false;
  }
  if (boundFileId && match[1] !== boundFileId) {
    return false;
  }
  return true;
}

function validateBlockTree(
  blocks: readonly Block[],
  boundFileId: string | undefined,
  depth: number,
  counter: { count: number }
): void {
  if (depth > MAX_NOTE_DEPTH) {
    throw new NoteValidationError(
      422,
      'NOTE_DEPTH_EXCEEDED',
      `Note block nesting exceeds max depth (${MAX_NOTE_DEPTH})`
    );
  }
  for (const block of blocks) {
    counter.count += 1;
    if (counter.count > MAX_NOTE_BLOCKS) {
      throw new NoteValidationError(
        422,
        'NOTE_BLOCK_LIMIT_EXCEEDED',
        `Note exceeds maximum block count (${MAX_NOTE_BLOCKS})`
      );
    }

    for (const run of block.text) {
      const link = run.marks?.link;
      if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
        throw new NoteValidationError(
          422,
          'INVALID_LINK_URL',
          'Disallowed link URL scheme in note content'
        );
      }
    }

    if (typeof block.props.src === 'string' && !isAllowedNoteMediaUrl(block.props.src, boundFileId)) {
      throw new NoteValidationError(
        422,
        'INVALID_MEDIA_URL',
        'Disallowed media URL in note block; upload attachments through the host API'
      );
    }

    if (block.props.database) {
      const colTypeById = new Map(
        block.props.database.columns.map((col) => [col.id, col.type])
      );
      for (const row of block.props.database.rows) {
        for (const [colId, cell] of Object.entries(row.cells)) {
          const colType = colTypeById.get(colId);
          if (
            colType === 'image' &&
            typeof cell.text === 'string' &&
            cell.text.trim() !== '' &&
            !isAllowedNoteMediaUrl(cell.text, boundFileId)
          ) {
            throw new NoteValidationError(
              422,
              'INVALID_MEDIA_URL',
              'Disallowed image URL in database cell'
            );
          }
          if (
            colType === 'url' &&
            typeof cell.text === 'string' &&
            cell.text.trim() !== '' &&
            !isAllowedNoteLinkHref(cell.text)
          ) {
            throw new NoteValidationError(
              422,
              'INVALID_LINK_URL',
              'Disallowed link URL scheme in database cell'
            );
          }
          if (cell.runs) {
            for (const run of cell.runs) {
              const link = run.marks?.link;
              if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
                throw new NoteValidationError(
                  422,
                  'INVALID_LINK_URL',
                  'Disallowed link URL scheme in database cell'
                );
              }
            }
          }
          if (cell.files) {
            for (const f of cell.files) {
              if (!isAllowedNoteMediaUrl(f.url, boundFileId)) {
                throw new NoteValidationError(
                  422,
                  'INVALID_MEDIA_URL',
                  'Disallowed attachment URL in database cell'
                );
              }
            }
          }
          if (cell.people) {
            for (const person of cell.people) {
              if (
                typeof person.avatarUrl === 'string' &&
                !isAllowedNoteMediaUrl(person.avatarUrl, boundFileId)
              ) {
                throw new NoteValidationError(
                  422,
                  'INVALID_MEDIA_URL',
                  'Disallowed avatar URL in database cell'
                );
              }
            }
          }
        }
        if (row.page?.content) {
          for (const run of row.page.content) {
            const link = run.marks?.link;
            if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
              throw new NoteValidationError(
                422,
                'INVALID_LINK_URL',
                'Disallowed link URL scheme in database row page'
              );
            }
          }
        }
      }
    }

    if (block.props.table) {
      for (const row of block.props.table.rows) {
        for (const cell of Object.values(row.cells)) {
          if (cell.runs) {
            for (const run of cell.runs) {
              const link = run.marks?.link;
              if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
                throw new NoteValidationError(
                  422,
                  'INVALID_LINK_URL',
                  'Disallowed link URL scheme in table cell'
                );
              }
            }
          }
        }
      }
    }

    if (block.children.length > 0) {
      validateBlockTree(block.children, boundFileId, depth + 1, counter);
    }
  }
}

function inspectRawInputUrls(
  rawBlocks: unknown,
  boundFileId: string | undefined,
  depth = 1
): void {
  if (!Array.isArray(rawBlocks)) return;
  if (depth > MAX_NOTE_DEPTH) {
    throw new NoteValidationError(
      422,
      'NOTE_DEPTH_EXCEEDED',
      `Note block nesting exceeds max depth (${MAX_NOTE_DEPTH})`
    );
  }
  for (const item of rawBlocks) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    if (Array.isArray(obj.text)) {
      for (const run of obj.text) {
        if (!run || typeof run !== 'object' || Array.isArray(run)) continue;
        const marks = (run as Record<string, unknown>).marks;
        if (marks && typeof marks === 'object' && !Array.isArray(marks)) {
          const link = (marks as Record<string, unknown>).link;
          if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
            throw new NoteValidationError(
              422,
              'INVALID_LINK_URL',
              'Disallowed link URL scheme in note content'
            );
          }
        }
      }
    }
    if (obj.props && typeof obj.props === 'object' && !Array.isArray(obj.props)) {
      const props = obj.props as Record<string, unknown>;
      if (typeof props.src === 'string' && !isAllowedNoteMediaUrl(props.src, boundFileId)) {
        throw new NoteValidationError(
          422,
          'INVALID_MEDIA_URL',
          'Disallowed media URL in note block; upload attachments through the host API'
        );
      }
    }
    if (Array.isArray(obj.children)) {
      inspectRawInputUrls(obj.children, boundFileId, depth + 1);
    }
  }
}

/**
 * Validates untrusted Nobita v1 JSON payloads, enforcing schema version `1`,
 * block/depth/byte caps, and host link/media allowlists (`AC-18` / `AC-35`).
 */
export function validateAndNormalizeNoteDoc(
  rawInput: unknown,
  options?: { fileId?: string; expectedTitle?: string }
): ValidatedNoteDocument {
  let candidate: unknown = rawInput;
  if (typeof candidate === 'string') {
    if (Buffer.byteLength(candidate, 'utf8') > MAX_NOTE_DOC_BYTES) {
      throw new NoteValidationError(
        413,
        'NOTE_TOO_LARGE',
        `Note payload exceeds ${MAX_NOTE_DOC_BYTES} bytes`
      );
    }
    try {
      candidate = JSON.parse(candidate) as unknown;
    } catch {
      throw new NoteValidationError(400, 'INVALID_NOTE_JSON', 'Invalid note JSON syntax');
    }
  }

  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    throw new NoteValidationError(400, 'INVALID_NOTE_DOC', 'Note document must be a JSON object');
  }

  const rawRecord = candidate as Record<string, unknown>;
  const rawVersion = rawRecord.version;
  if (rawVersion !== undefined) {
    if (
      typeof rawVersion !== 'number' ||
      !Number.isSafeInteger(rawVersion) ||
      rawVersion < 1 ||
      rawVersion > SUPPORTED_NOTE_DOC_VERSION
    ) {
      throw new NoteValidationError(
        422,
        'UNSUPPORTED_DOC_VERSION',
        `Unsupported Nobita document version: ${String(rawVersion)}`
      );
    }
  }

  inspectRawInputUrls(rawRecord.blocks, options?.fileId);

  let parsed: Doc;
  try {
    parsed = parseDoc(candidate);
  } catch (err) {
    if (err instanceof RangeError) {
      throw new NoteValidationError(422, 'UNSUPPORTED_DOC_VERSION', err.message);
    }
    throw new NoteValidationError(400, 'INVALID_NOTE_DOC', 'Failed to parse Nobita document');
  }

  if (options?.expectedTitle && !parsed.title.trim()) {
    parsed = { ...parsed, title: options.expectedTitle };
  }

  validateBlockTree(parsed.blocks, options?.fileId, 1, { count: 0 });

  const serializedJson = JSON.stringify(parsed);
  const sizeBytes = Buffer.byteLength(serializedJson, 'utf8');
  if (sizeBytes > MAX_NOTE_DOC_BYTES) {
    throw new NoteValidationError(
      413,
      'NOTE_TOO_LARGE',
      `Normalized note exceeds ${MAX_NOTE_DOC_BYTES} bytes`
    );
  }

  const contentSha256 = crypto
    .createHash('sha256')
    .update(serializedJson)
    .digest('hex');
  const plainTextExcerpt = blocksToMarkdown(parsed)
    .trim()
    .slice(0, MAX_NOTE_EXCERPT_CHARS);

  return {
    doc: parsed,
    serializedJson,
    sizeBytes,
    contentSha256,
    plainTextExcerpt,
  };
}

/**
 * Verifies raster image magic bytes so SVG/HTML cannot masquerade as PNG/JPEG/GIF/WebP.
 */
export function detectImageMagicMime(bytes: Uint8Array): string | null {
  if (bytes.byteLength < 12) {
    return null;
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return 'image/png';
  }
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  // GIF: GIF87a / GIF89a
  if (
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return 'image/gif';
  }
  // WebP: RIFF....WEBP
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }
  return null;
}

export function normalizeAttachmentFileName(rawName: unknown): string {
  const raw = typeof rawName === 'string' ? rawName.trim() : '';
  const sanitized = raw.replace(/[/\\\u0000-\u001f\u007f]/g, '_').slice(0, 128);
  return sanitized || 'attachment.bin';
}
