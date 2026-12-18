import { describe, expect, it } from 'vitest';
import { createBlock, createDoc } from '@nobita/core';
import {
  createInitialNoteDoc,
  detectImageMagicMime,
  isAllowedNoteLinkHref,
  isAllowedNoteMediaUrl,
  MAX_NOTE_BLOCKS,
  MAX_NOTE_DEPTH,
  MAX_NOTE_DOC_BYTES,
  normalizeNoteFileName,
  NoteValidationError,
  validateAndNormalizeNoteDoc,
} from '../../src/domain/nobita-note.js';
import { normalizeHttpRoute } from '../../src/observability/telemetry-sanitizer.js';

const PNG_HEADER = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
]);

describe('Nobita Files Note domain validation & route normalization', () => {
  it('normalizes .nobita.json filenames and rejects traversal or control bytes', () => {
    expect(normalizeNoteFileName('設計メモ')).toBe('設計メモ.nobita.json');
    expect(normalizeNoteFileName('議事録.nobita.json')).toBe('議事録.nobita.json');

    expect(() => normalizeNoteFileName('../escape')).toThrow(NoteValidationError);
    expect(() => normalizeNoteFileName('dir/file')).toThrow(NoteValidationError);
    expect(() => normalizeNoteFileName('bad\x00name')).toThrow(NoteValidationError);
    expect(() => normalizeNoteFileName('   ')).toThrow(NoteValidationError);
  });

  it('validates Nobita v1 JSON round-trip and rejects schema version > 1', () => {
    const fileId = '11111111-1111-4111-8111-111111111111';
    const doc = createInitialNoteDoc('議事録', fileId);
    doc.blocks.push(
      createBlock('paragraph', {
        text: [
          { text: '安全なリンク: ' },
          { text: 'Docs', marks: { link: 'https://example.com/docs' } },
        ],
      })
    );

    const validated = validateAndNormalizeNoteDoc(doc, { fileId });
    expect(validated.doc.version).toBe(1);
    expect(validated.sizeBytes).toBeGreaterThan(0);
    expect(validated.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(validated.plainTextExcerpt).toContain('安全なリンク');

    try {
      validateAndNormalizeNoteDoc({ ...doc, version: 2 }, { fileId });
      expect.unreachable('should reject version > 1');
    } catch (err) {
      expect(err).toBeInstanceOf(NoteValidationError);
      expect((err as NoteValidationError).status).toBe(422);
      expect((err as NoteValidationError).code).toBe('UNSUPPORTED_DOC_VERSION');
    }
  });

  it('blocks javascript:/data:/protocol-relative links and external/cross-note media URLs', () => {
    const fileId = '11111111-1111-4111-8111-111111111111';
    const otherFileId = '22222222-2222-4222-8222-222222222222';

    expect(isAllowedNoteLinkHref('https://example.com/path')).toBe(true);
    expect(isAllowedNoteLinkHref('mailto:user@example.com')).toBe(true);
    expect(isAllowedNoteLinkHref('#section-1')).toBe(true);
    expect(isAllowedNoteLinkHref('javascript:alert(1)')).toBe(false);
    expect(isAllowedNoteLinkHref('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isAllowedNoteLinkHref('//evil.example.com/phish')).toBe(false);

    expect(
      isAllowedNoteMediaUrl(`/api/notes/${fileId}/attachments/att-123`, fileId)
    ).toBe(true);
    expect(
      isAllowedNoteMediaUrl(`/api/notes/${otherFileId}/attachments/att-123`, fileId)
    ).toBe(false);
    expect(isAllowedNoteMediaUrl('https://evil.example.com/x.png', fileId)).toBe(false);
    expect(isAllowedNoteMediaUrl('data:image/png;base64,AAAA', fileId)).toBe(false);

    const badLinkDoc = createDoc({
      id: fileId,
      title: 'XSS Link',
      blocks: [
        createBlock('paragraph', {
          text: [{ text: 'click', marks: { link: 'javascript:alert(1)' } }],
        }),
      ],
    });
    expect(() => validateAndNormalizeNoteDoc(badLinkDoc, { fileId })).toThrow(
      NoteValidationError
    );

    const badImgDoc = createDoc({
      id: fileId,
      title: 'External Img',
      blocks: [
        createBlock('image', {
          props: { src: 'https://evil.example.com/tracker.png' },
        }),
      ],
    });
    expect(() => validateAndNormalizeNoteDoc(badImgDoc, { fileId })).toThrow(
      NoteValidationError
    );
  });

  it('enforces max block count, nesting depth, byte size, magic-byte MIME, and route templates', () => {
    const tooManyBlocksDoc = createDoc({
      title: 'Many Blocks',
      blocks: Array.from({ length: MAX_NOTE_BLOCKS + 1 }, () =>
        createBlock('paragraph', { text: 'x' })
      ),
    });
    expect(() => validateAndNormalizeNoteDoc(tooManyBlocksDoc)).toThrow(
      NoteValidationError
    );

    let nested = createBlock('paragraph', { text: 'leaf' });
    for (let i = 0; i <= MAX_NOTE_DEPTH + 1; i++) {
      nested = createBlock('bulleted', { text: 'n', children: [nested] });
    }
    const tooDeepDoc = createDoc({ title: 'Deep', blocks: [nested] });
    expect(() => validateAndNormalizeNoteDoc(tooDeepDoc)).toThrow(NoteValidationError);

    const oversizedRaw = JSON.stringify({
      version: 1,
      id: 'd',
      title: 'Big',
      blocks: [{ id: 'b', type: 'paragraph', text: [{ text: 'a'.repeat(MAX_NOTE_DOC_BYTES + 10) }], props: {}, children: [] }],
    });
    expect(() => validateAndNormalizeNoteDoc(oversizedRaw)).toThrow(NoteValidationError);

    expect(detectImageMagicMime(PNG_HEADER)).toBe('image/png');
    const svgBytes = new TextEncoder().encode('<svg onload=alert(1)></svg>');
    expect(detectImageMagicMime(svgBytes)).toBeNull();

    expect(normalizeHttpRoute('POST', '/v1/oltp/notes')).toBe('/v1/oltp/notes');
    expect(normalizeHttpRoute('GET', '/v1/oltp/notes/1234')).toBe('/v1/oltp/notes/:fileId');
    expect(normalizeHttpRoute('GET', '/v1/oltp/notes/1234/versions')).toBe(
      '/v1/oltp/notes/:fileId/versions'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/notes/1234/versions/2/restore')).toBe(
      '/v1/oltp/notes/:fileId/versions/:versionNum/restore'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/notes/1234/attachments')).toBe(
      '/v1/oltp/notes/:fileId/attachments'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/notes/1234/attachments/att-9')).toBe(
      '/v1/oltp/notes/:fileId/attachments/:attachmentId'
    );

    const dbFileId = '33333333-3333-4333-8333-333333333333';
    const validDbDoc = createDoc({
      id: dbFileId,
      title: 'DB Columns',
      blocks: [
        createBlock('database', {
          props: {
            database: {
              variant: 'database',
              columns: [
                { id: 'c_img', name: 'Cover', type: 'image' },
                { id: 'c_url', name: 'Website', type: 'url' },
              ],
              rows: [
                {
                  id: 'r1',
                  cells: {
                    c_img: { text: `/api/notes/${dbFileId}/attachments/att-ok` },
                    c_url: { text: 'https://example.com' },
                  },
                },
              ],
            },
          },
        }),
      ],
    });
    expect(validateAndNormalizeNoteDoc(validDbDoc, { fileId: dbFileId }).doc.id).toBe(dbFileId);

    const badDbImgDoc = createDoc({
      id: dbFileId,
      title: 'Bad DB Img',
      blocks: [
        createBlock('database', {
          props: {
            database: {
              variant: 'database',
              columns: [{ id: 'c_img', name: 'Cover', type: 'image' }],
              rows: [
                {
                  id: 'r1',
                  cells: { c_img: { text: 'https://evil.example.com/tracker.png' } },
                },
              ],
            },
          },
        }),
      ],
    });
    expect(() => validateAndNormalizeNoteDoc(badDbImgDoc, { fileId: dbFileId })).toThrow(
      NoteValidationError
    );

    const badDbUrlDoc = createDoc({
      id: dbFileId,
      title: 'Bad DB Url',
      blocks: [
        createBlock('database', {
          props: {
            database: {
              variant: 'database',
              columns: [{ id: 'c_url', name: 'Website', type: 'url' }],
              rows: [
                {
                  id: 'r1',
                  cells: { c_url: { text: 'javascript:alert(1)' } },
                },
              ],
            },
          },
        }),
      ],
    });
    expect(() => validateAndNormalizeNoteDoc(badDbUrlDoc, { fileId: dbFileId })).toThrow(
      NoteValidationError
    );
  });
});
