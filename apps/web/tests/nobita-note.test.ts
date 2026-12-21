import assert from 'node:assert/strict';
import test from 'node:test';
import {
  FILES_NOTE_MIME_TYPE,
  isNobitaNoteFile,
  normalizeNoteFileName,
  sanitizeFilesNoteMediaUrl,
} from '../src/lib/nobita';
import { isWopiEditableFile } from '../src/lib/wopi';
import {
  applyDeltaChangesToCache,
  type DeltaCacheContext,
} from '../src/lib/sync-store/delta';
import type { PersistedDirectoryRecord } from '../src/lib/sync-idb';
import type { FileItem, FolderSummary, SyncDeltaItem } from '../src/types/files';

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

  const ordinaryUploadedJson = {
    name: 'imported.nobita.json',
    extension: 'nobita.json',
    mime_type: 'application/json',
  };
  const ordinaryNullMime = {
    name: 'imported.nobita.json',
    extension: 'nobita.json',
    mime_type: null,
  };
  assert.equal(isNobitaNoteFile(ordinaryUploadedJson), false);
  assert.equal(isNobitaNoteFile(ordinaryNullMime), false);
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
  assert.equal(
    sanitizeFilesNoteMediaUrl('/api/notes/%E0%A4%A/attachments/att-001', fileId),
    null
  );
});

test('applyDeltaChangesToCache handles note creation and version updates across file and note actions', () => {
  const filesById = new Map<string, FileItem>();
  const foldersById = new Map<string, FolderSummary>();
  const dirRecord: PersistedDirectoryRecord = {
    dirKey: 'fld-1',
    folderId: 'fld-1',
    accessMode: 'full',
    effectiveRole: 'editor',
    capabilities: [],
    breadcrumbs: [],
    folderIds: [],
    fileIds: [],
    nextCursor: null,
    lastAccessedAt: 0,
    revalidatedAt: 0,
    stale: false,
  };
  const directoriesByKey = new Map<string, PersistedDirectoryRecord>([['fld-1', dirRecord]]);
  const ctx: DeltaCacheContext = {
    userId: 'u-1',
    foldersById,
    filesById,
    directoriesByKey,
    rootFolderIds: ['fld-1'],
    pinnedFolderIds: [],
    activeDirKey: 'fld-1',
    setActiveDirectoryNotice: () => {},
    evictSubtreeFromCache: () => false,
    bootstrapForce: () => {},
    upsertFolderInCache: (f) => foldersById.set(f.id, f),
    upsertFileInCache: (file) => {
      filesById.set(file.id, file);
      if (!dirRecord.fileIds.includes(file.id)) dirRecord.fileIds.push(file.id);
    },
  };

  const changes: SyncDeltaItem[] = [
    {
      seq: 1,
      entityType: 'file',
      entityId: 'note-1',
      folderId: 'fld-1',
      action: 'note.create',
      targetUserId: null,
      payload: {
        name: 'Memo.nobita.json',
        extension: 'nobita.json',
        mimeType: FILES_NOTE_MIME_TYPE,
        sizeBytes: 120,
        currentVersionNum: 1,
        metaVersion: 1,
        classification: 'internal',
        updatedAt: '2026-12-18T00:00:00.000Z',
      },
      createdAt: '2026-12-18T00:00:00.000Z',
    },
    {
      seq: 2,
      entityType: 'file',
      entityId: 'note-1',
      folderId: 'fld-1',
      action: 'note.update',
      targetUserId: null,
      payload: {
        sizeBytes: 340,
        currentVersionNum: 2,
        metaVersion: 2,
        updatedAt: '2026-12-18T00:01:00.000Z',
      },
      createdAt: '2026-12-18T00:01:00.000Z',
    },
  ];

  applyDeltaChangesToCache(changes, ctx);
  const cached = filesById.get('note-1');
  assert.ok(cached);
  assert.equal(cached.size_bytes, 340);
  assert.equal(cached.current_version_num, 2);
  assert.equal(cached.meta_version, 2);
});
