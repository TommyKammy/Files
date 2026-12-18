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
export const MAX_NOTE_DOC_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_NOTE_BLOCKS = 2000;
export const MAX_NOTE_DEPTH = 16;
export const MAX_NOTE_EXCERPT_CHARS = 4000;
export const MAX_EDGE_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MiB

export const ALLOWED_ATTACHMENT_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

const NOTE_ATTACHMENT_URL_RE =
  /^\/(?:api|v1\/oltp)\/notes\/([A-Za-z0-9-]+)\/attachments\/([A-Za-z0-9-]+)$/;

export class EdgeNoteValidationError extends Error {
  constructor(
    public readonly status: 400 | 404 | 413 | 415 | 422,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'EdgeNoteValidationError';
  }
}

export interface ValidatedEdgeNoteDocument {
  doc: Doc;
  serializedJson: string;
  sizeBytes: number;
  contentSha256: string;
  plainTextExcerpt: string;
}

const utf8Encoder = new TextEncoder();

export function normalizeNoteFileName(rawName: unknown): string {
  if (typeof rawName !== 'string') {
    throw new EdgeNoteValidationError(400, 'INVALID_NAME', 'Note name must be a string');
  }
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 255) {
    throw new EdgeNoteValidationError(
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
    throw new EdgeNoteValidationError(
      400,
      'INVALID_NAME',
      'Note name contains invalid characters'
    );
  }
  const normalized = trimmed.toLowerCase().endsWith(FILES_NOTE_SUFFIX)
    ? trimmed
    : `${trimmed}${FILES_NOTE_SUFFIX}`;
  if (normalized.length > 255) {
    throw new EdgeNoteValidationError(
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

export function isAllowedNoteLinkHref(rawHref: string): boolean {
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.startsWith('//') || /[\u0000-\u001f\u007f]/.test(trimmed)) {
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

function inspectRawInputUrls(
  rawBlocks: unknown,
  boundFileId: string | undefined,
  depth = 1
): void {
  if (!Array.isArray(rawBlocks)) return;
  if (depth > MAX_NOTE_DEPTH) {
    throw new EdgeNoteValidationError(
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
            throw new EdgeNoteValidationError(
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
        throw new EdgeNoteValidationError(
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

function validateBlockTree(
  blocks: readonly Block[],
  boundFileId: string | undefined,
  depth: number,
  counter: { count: number }
): void {
  if (depth > MAX_NOTE_DEPTH) {
    throw new EdgeNoteValidationError(
      422,
      'NOTE_DEPTH_EXCEEDED',
      `Note block nesting exceeds max depth (${MAX_NOTE_DEPTH})`
    );
  }
  for (const block of blocks) {
    counter.count += 1;
    if (counter.count > MAX_NOTE_BLOCKS) {
      throw new EdgeNoteValidationError(
        422,
        'NOTE_BLOCK_LIMIT_EXCEEDED',
        `Note exceeds maximum block count (${MAX_NOTE_BLOCKS})`
      );
    }
    for (const run of block.text) {
      const link = run.marks?.link;
      if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
        throw new EdgeNoteValidationError(
          422,
          'INVALID_LINK_URL',
          'Disallowed link URL scheme in note content'
        );
      }
    }
    if (typeof block.props.src === 'string' && !isAllowedNoteMediaUrl(block.props.src, boundFileId)) {
      throw new EdgeNoteValidationError(
        422,
        'INVALID_MEDIA_URL',
        'Disallowed media URL in note block'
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
            throw new EdgeNoteValidationError(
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
            throw new EdgeNoteValidationError(
              422,
              'INVALID_LINK_URL',
              'Disallowed link URL scheme in database cell'
            );
          }
          if (cell.runs) {
            for (const run of cell.runs) {
              const link = run.marks?.link;
              if (typeof link === 'string' && !isAllowedNoteLinkHref(link)) {
                throw new EdgeNoteValidationError(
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
                throw new EdgeNoteValidationError(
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
                throw new EdgeNoteValidationError(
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
              throw new EdgeNoteValidationError(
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
                throw new EdgeNoteValidationError(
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

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function validateAndNormalizeNoteDoc(
  rawInput: unknown,
  options?: { fileId?: string; expectedTitle?: string }
): Promise<ValidatedEdgeNoteDocument> {
  let candidate: unknown = rawInput;
  if (typeof candidate === 'string') {
    if (utf8Encoder.encode(candidate).byteLength > MAX_NOTE_DOC_BYTES) {
      throw new EdgeNoteValidationError(
        413,
        'NOTE_TOO_LARGE',
        `Note payload exceeds ${MAX_NOTE_DOC_BYTES} bytes`
      );
    }
    try {
      candidate = JSON.parse(candidate) as unknown;
    } catch {
      throw new EdgeNoteValidationError(400, 'INVALID_NOTE_JSON', 'Invalid note JSON syntax');
    }
  }

  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    throw new EdgeNoteValidationError(400, 'INVALID_NOTE_DOC', 'Note document must be a JSON object');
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
      throw new EdgeNoteValidationError(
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
      throw new EdgeNoteValidationError(422, 'UNSUPPORTED_DOC_VERSION', err.message);
    }
    throw new EdgeNoteValidationError(400, 'INVALID_NOTE_DOC', 'Failed to parse Nobita document');
  }

  if (options?.expectedTitle && !parsed.title.trim()) {
    parsed = { ...parsed, title: options.expectedTitle };
  }
  if (options?.fileId) {
    parsed = { ...parsed, id: options.fileId };
  }

  validateBlockTree(parsed.blocks, options?.fileId, 1, { count: 0 });

  const serializedJson = JSON.stringify(parsed);
  const bytes = utf8Encoder.encode(serializedJson);
  if (bytes.byteLength > MAX_NOTE_DOC_BYTES) {
    throw new EdgeNoteValidationError(
      413,
      'NOTE_TOO_LARGE',
      `Normalized note exceeds ${MAX_NOTE_DOC_BYTES} bytes`
    );
  }

  const contentSha256 = await sha256HexBytes(bytes);
  const plainTextExcerpt = blocksToMarkdown(parsed)
    .trim()
    .slice(0, MAX_NOTE_EXCERPT_CHARS);

  return {
    doc: parsed,
    serializedJson,
    sizeBytes: bytes.byteLength,
    contentSha256,
    plainTextExcerpt,
  };
}

export function detectImageMagicMime(bytes: Uint8Array): string | null {
  if (bytes.byteLength < 12) return null;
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
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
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

export interface ClonedNoteCopyArtifacts {
  r2ObjectKey: string;
  sizeBytes: number;
  totalSizeBytes: number;
  createdR2Keys: string[];
}

export async function cloneNoteR2ArtifactsForCopy(input: {
  bucket: R2Bucket;
  tenantId: string;
  sourceFileId: string;
  sourceR2ObjectKey: string;
  targetFileId: string;
  targetVersionId: string;
}): Promise<ClonedNoteCopyArtifacts | null> {
  const { bucket, tenantId, sourceFileId, sourceR2ObjectKey, targetFileId, targetVersionId } = input;
  const srcObj = await bucket.get(sourceR2ObjectKey);
  if (!srcObj) {
    return null;
  }
  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(await srcObj.text());
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return null;
    }
    parsed = raw as Record<string, unknown>;
  } catch {
    return null;
  }

  const createdR2Keys: string[] = [];
  const attachmentIdMap = new Map<string, string>();
  let clonedAttachmentBytes = 0;

  async function cloneAttachmentUrl(rawUrl: string): Promise<string> {
    const match = NOTE_ATTACHMENT_URL_RE.exec(rawUrl.trim());
    if (!match || match[1] !== sourceFileId) {
      return rawUrl;
    }
    const oldAttachmentId = match[2];
    if (!attachmentIdMap.has(oldAttachmentId)) {
      const srcAttKey = `tenants/${tenantId}/note-attachments/${sourceFileId}/${oldAttachmentId}`;
      const srcAttObj = await bucket.get(srcAttKey);
      if (srcAttObj) {
        const newAttachmentId = crypto.randomUUID();
        const destAttKey = `tenants/${tenantId}/note-attachments/${targetFileId}/${newAttachmentId}`;
        const attBytes = await srcAttObj.arrayBuffer();
        await bucket.put(destAttKey, attBytes, {
          httpMetadata: srcAttObj.httpMetadata,
          customMetadata: {
            ...(srcAttObj.customMetadata ?? {}),
            tenantId,
            fileId: targetFileId,
            attachmentId: newAttachmentId,
            copiedFromFileId: sourceFileId,
          },
        });
        createdR2Keys.push(destAttKey);
        clonedAttachmentBytes += attBytes.byteLength;
        attachmentIdMap.set(oldAttachmentId, newAttachmentId);
      }
    }
    const clonedAttachmentId = attachmentIdMap.get(oldAttachmentId);
    return clonedAttachmentId
      ? `/api/notes/${encodeURIComponent(targetFileId)}/attachments/${encodeURIComponent(clonedAttachmentId)}`
      : rawUrl;
  }

  async function rewriteBlocks(rawBlocks: unknown, depth = 1): Promise<void> {
    if (!Array.isArray(rawBlocks) || depth > MAX_NOTE_DEPTH) return;
    for (const item of rawBlocks) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const obj = item as Record<string, unknown>;
      if (obj.props && typeof obj.props === 'object' && !Array.isArray(obj.props)) {
        const props = obj.props as Record<string, unknown>;
        if (typeof props.src === 'string') {
          props.src = await cloneAttachmentUrl(props.src);
        }
        if (
          props.database &&
          typeof props.database === 'object' &&
          !Array.isArray(props.database)
        ) {
          const database = props.database as Record<string, unknown>;
          const columnTypeById = new Map<string, string>();
          if (Array.isArray(database.columns)) {
            for (const col of database.columns) {
              if (col && typeof col === 'object' && !Array.isArray(col)) {
                const rec = col as Record<string, unknown>;
                if (typeof rec.id === 'string' && typeof rec.type === 'string') {
                  columnTypeById.set(rec.id, rec.type);
                }
              }
            }
          }
          if (Array.isArray(database.rows)) {
            for (const rawRow of database.rows) {
              if (!rawRow || typeof rawRow !== 'object' || Array.isArray(rawRow)) {
                continue;
              }
              const row = rawRow as Record<string, unknown>;
              if (!row.cells || typeof row.cells !== 'object' || Array.isArray(row.cells)) {
                continue;
              }
              for (const [colId, rawCell] of Object.entries(
                row.cells as Record<string, unknown>
              )) {
                if (!rawCell || typeof rawCell !== 'object' || Array.isArray(rawCell)) {
                  continue;
                }
                const cell = rawCell as Record<string, unknown>;
                if (
                  columnTypeById.get(colId) === 'image' &&
                  typeof cell.text === 'string'
                ) {
                  cell.text = await cloneAttachmentUrl(cell.text);
                }
                if (Array.isArray(cell.files)) {
                  for (const rawFile of cell.files) {
                    if (rawFile && typeof rawFile === 'object' && !Array.isArray(rawFile)) {
                      const fileEntry = rawFile as Record<string, unknown>;
                      if (typeof fileEntry.url === 'string') {
                        fileEntry.url = await cloneAttachmentUrl(fileEntry.url);
                      }
                    }
                  }
                }
                if (Array.isArray(cell.people)) {
                  for (const rawPerson of cell.people) {
                    if (
                      rawPerson &&
                      typeof rawPerson === 'object' &&
                      !Array.isArray(rawPerson)
                    ) {
                      const person = rawPerson as Record<string, unknown>;
                      if (typeof person.avatarUrl === 'string') {
                        person.avatarUrl = await cloneAttachmentUrl(person.avatarUrl);
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
      if (Array.isArray(obj.children)) {
        await rewriteBlocks(obj.children, depth + 1);
      }
    }
  }

  try {
    if (typeof parsed.id === 'string') {
      parsed.id = targetFileId;
    }
    await rewriteBlocks(parsed.blocks);

    const serialized = JSON.stringify(parsed);
    const bytes = utf8Encoder.encode(serialized);
    const targetR2Key = `tenants/${tenantId}/objects/${targetFileId}/v1-${targetVersionId}`;
    await bucket.put(targetR2Key, bytes, {
      httpMetadata: { contentType: FILES_NOTE_MIME_TYPE },
      customMetadata: {
        tenantId,
        fileId: targetFileId,
        versionNum: '1',
      },
    });
    createdR2Keys.push(targetR2Key);

    return {
      r2ObjectKey: targetR2Key,
      sizeBytes: bytes.byteLength,
      totalSizeBytes: bytes.byteLength + clonedAttachmentBytes,
      createdR2Keys,
    };
  } catch (err) {
    await Promise.allSettled(createdR2Keys.map((key) => bucket.delete(key)));
    throw err;
  }
}
