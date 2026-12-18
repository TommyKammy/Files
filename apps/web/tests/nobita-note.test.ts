import assert from 'node:assert/strict';
import test from 'node:test';
import {
  FILES_NOTE_MIME_TYPE,
  isNobitaNoteFile,
  normalizeNoteFileName,
  sanitizeFilesNoteMediaUrl,
} from '../src/lib/nobita';
import { isWopiEditableFile } from '../src/lib/wopi';

test('isNobitaNoteFile detects .nobita.json and stays disjoint from WOPI Office files', () => {
  const noteFile = {
    name: '議事録.nobita.json',
    extension: 'nobita.json',
    mime_type: FILES_NOTE_MIME_TYPE,
  };
  const docxFile = {
    name: 'Spec.docx',
    extension: 'docx',
    mime_type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  };

  assert.equal(isNobitaNoteFile(noteFile), true);
  assert.equal(isWopiEditableFile(noteFile), false);

  assert.equal(isNobitaNoteFile(docxFile), false);
  assert.equal(isWopiEditableFile(docxFile), true);
});

test('normalizeNoteFileName appends .nobita.json cleanly', () => {
  assert.equal(normalizeNoteFileName('設計メモ'), '設計メモ.nobita.json');
  assert.equal(normalizeNoteFileName('設計メモ.nobita.json'), '設計メモ.nobita.json');
  assert.equal(normalizeNoteFileName('   '), '');
});

test('sanitizeFilesNoteMediaUrl only permits same-origin attachments bound to active fileId', () => {
  const fileId = 'file-abc-123';
  assert.equal(
    sanitizeFilesNoteMediaUrl('/api/notes/file-abc-123/attachments/att-001', fileId),
    '/api/notes/file-abc-123/attachments/att-001'
  );
  assert.equal(
    sanitizeFilesNoteMediaUrl('/api/notes/other-file/attachments/att-001', fileId),
    null
  );
  assert.equal(sanitizeFilesNoteMediaUrl('https://evil.example.com/x.png', fileId), null);
  assert.equal(sanitizeFilesNoteMediaUrl('javascript:alert(1)', fileId), null);
  assert.equal(sanitizeFilesNoteMediaUrl('data:image/png;base64,AAAA', fileId), null);
  assert.equal(sanitizeFilesNoteMediaUrl('//evil.example.com/a.png', fileId), null);
  assert.equal(
    sanitizeFilesNoteMediaUrl('/api/notes/file-abc-123/attachments/att-001?token=leak', fileId),
    null
  );
});
