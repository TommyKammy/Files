import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ApiClientError,
  MULTIPART_THRESHOLD_BYTES,
} from '@/lib/files-api/core';
import {
  isRetryablePartUploadError,
  uploadPartWithRetry,
  uploadWorkspaceFile,
} from '@/lib/files-api/upload';
import {
  collectOrderedFolderPaths,
  ensureFolderTree,
  extractUploadEntriesFromEntries,
  extractUploadEntriesFromFileList,
  readAllDirectoryEntries,
  type FileSystemDirectoryReaderLike,
  type FileSystemEntryLike,
} from '@/lib/folder-upload-tree';
import { normalizeFileVersionListResponse } from '@/lib/files-api/versions';
import { applyDeltaChangesToCache } from '@/lib/sync-store/delta';
import {
  captureObservedBaseSnapshotFromDirectory,
  resolveBaseForQueueSnapshot,
} from '@/lib/use-file-dropzone-uploader';
import type { FileItem, FileVersionListResponse, FolderChildrenResponse, FolderSummary } from '@/types/files';

function makeFileEntry(name: string, content = 'hello'): FileSystemEntryLike {
  const file = new File([content], name, { type: 'text/plain' });
  return {
    isFile: true,
    isDirectory: false,
    name,
    file: (cb) => cb(file),
  };
}

function makeBatchedDirEntry(
  name: string,
  batches: FileSystemEntryLike[][]
): FileSystemEntryLike {
  return {
    isFile: false,
    isDirectory: true,
    name,
    createReader: (): FileSystemDirectoryReaderLike => {
      let idx = 0;
      return {
        readEntries: (cb) => {
          const next = idx < batches.length ? batches[idx] : [];
          idx += 1;
          cb(next);
        },
      };
    },
  };
}

function makeFolderSummary(id: string, parentId: string | null, name: string): FolderSummary {
  return {
    id,
    parent_id: parentId,
    name,
    classification: 'internal',
    is_pinned: 0,
    version: 1,
    updated_at: '2026-11-21T00:00:00Z',
  };
}

test('readAllDirectoryEntries reads all batches until readEntries returns []', async () => {
  const batch1 = Array.from({ length: 100 }, (_, i) => makeFileEntry(`file-${i}.txt`));
  const batch2 = [makeFileEntry('file-100.txt'), makeFileEntry('file-101.txt')];
  const dir = makeBatchedDirEntry('root', [batch1, batch2]);
  const reader = dir.createReader!();

  const entries = await readAllDirectoryEntries(reader);
  assert.equal(entries.length, 102);
  assert.equal(entries[0].name, 'file-0.txt');
  assert.equal(entries[101].name, 'file-101.txt');
});

test('extractUploadEntriesFromEntries recursively extracts nested folder-relative paths', async () => {
  const nestedDir = makeBatchedDirEntry('2026', [
    [makeFileEntry('q1.pdf'), makeFileEntry('q2.pdf')],
  ]);
  const rootDir = makeBatchedDirEntry('reports', [
    [nestedDir, makeFileEntry('readme.md')],
  ]);
  const topFile = makeFileEntry('loose.txt');

  const tree = await extractUploadEntriesFromEntries([rootDir, topFile]);

  assert.deepEqual(tree.folderPaths, ['reports', 'reports/2026']);
  assert.deepEqual(
    tree.files.map((f) => ({ relativePath: f.relativePath, folderPath: f.folderPath })),
    [
      { relativePath: 'reports/2026/q1.pdf', folderPath: 'reports/2026' },
      { relativePath: 'reports/2026/q2.pdf', folderPath: 'reports/2026' },
      { relativePath: 'reports/readme.md', folderPath: 'reports' },
      { relativePath: 'loose.txt', folderPath: '' },
    ]
  );
});

test('extractUploadEntriesFromFileList handles webkitRelativePath and plain files', () => {
  const f1 = new File(['a'], 'a.txt');
  Object.defineProperty(f1, 'webkitRelativePath', { value: 'project/src/a.txt' });
  const f2 = new File(['b'], 'b.txt');
  Object.defineProperty(f2, 'webkitRelativePath', { value: 'project/b.txt' });
  const f3 = new File(['c'], 'c.txt');

  const tree = extractUploadEntriesFromFileList([f1, f2, f3]);
  assert.deepEqual(tree.folderPaths, ['project', 'project/src']);
  assert.deepEqual(
    tree.files.map((f) => ({ relativePath: f.relativePath, folderPath: f.folderPath })),
    [
      { relativePath: 'project/src/a.txt', folderPath: 'project/src' },
      { relativePath: 'project/b.txt', folderPath: 'project' },
      { relativePath: 'c.txt', folderPath: '' },
    ]
  );
});

test('collectOrderedFolderPaths deduplicates and sorts strictly parent before child', () => {
  const ordered = collectOrderedFolderPaths([
    'a/b/c',
    'x/y',
    'a/b',
    'a/b/c',
    '/x/y/z/',
  ]);

  assert.deepEqual(ordered, ['a', 'x', 'a/b', 'x/y', 'a/b/c', 'x/y/z']);
});

test('ensureFolderTree creates folders parent-before-child, deduplicates siblings, and handles 409 NAME_CONFLICT', async () => {
  const createCalls: Array<{ parentId: string | null; name: string }> = [];
  const listCalls: string[] = [];
  let seq = 1;

  const folderMap = await ensureFolderTree({
    rootFolderId: 'root-1',
    folderPaths: ['docs/2026/q1', 'docs/2026/q2', 'docs/2025'],
    createFolderFn: async (payload) => {
      createCalls.push({ parentId: payload.parentId, name: payload.name });
      // Simulate "docs" already existing on server (409 NAME_CONFLICT)
      if (payload.parentId === 'root-1' && payload.name === 'docs') {
        throw new ApiClientError(409, 'Folder already exists', 'NAME_CONFLICT');
      }
      seq += 1;
      return {
        folder: makeFolderSummary(`fld-${seq}`, payload.parentId, payload.name),
      };
    },
    listFolderChildrenFn: async (folderId): Promise<FolderChildrenResponse> => {
      listCalls.push(folderId);
      return {
        folder: makeFolderSummary(folderId, null, 'root'),
        effectiveRole: 'editor',
        folders: [
          makeFolderSummary('existing-docs', 'root-1', 'docs'),
          makeFolderSummary('existing-2025', 'existing-docs', '2025'),
        ],
        files: [],
        nextCursor: null,
      };
    },
  });

  // "docs" is attempted once, 409 triggers listFolderChildren('root-1'),
  // then children under 'existing-docs' are created in parent-before-child order.
  assert.deepEqual(createCalls, [
    { parentId: 'root-1', name: 'docs' },
    { parentId: 'existing-docs', name: '2025' },
    { parentId: 'existing-docs', name: '2026' },
    { parentId: 'fld-3', name: 'q1' },
    { parentId: 'fld-3', name: 'q2' },
  ]);
  assert.deepEqual(listCalls, ['root-1']);
  assert.equal(folderMap.get(''), 'root-1');
  assert.equal(folderMap.get('docs'), 'existing-docs');
  assert.equal(folderMap.get('docs/2025'), 'fld-2');
  assert.equal(folderMap.get('docs/2026'), 'fld-3');
  assert.equal(folderMap.get('docs/2026/q1'), 'fld-4');
  assert.equal(folderMap.get('docs/2026/q2'), 'fld-5');
});

test('ensureFolderTree reuses cached children on multiple 409 siblings without re-fetching', async () => {
  const listCalls: string[] = [];
  const folderMap = await ensureFolderTree({
    rootFolderId: 'root-1',
    folderPaths: ['alpha', 'beta'],
    createFolderFn: async () => {
      throw new ApiClientError(409, 'Conflict', 'NAME_CONFLICT');
    },
    listFolderChildrenFn: async (folderId): Promise<FolderChildrenResponse> => {
      listCalls.push(folderId);
      return {
        folder: makeFolderSummary(folderId, null, 'root'),
        effectiveRole: 'editor',
        folders: [
          makeFolderSummary('id-alpha', 'root-1', 'alpha'),
          makeFolderSummary('id-beta', 'root-1', 'beta'),
        ],
        files: [],
        nextCursor: null,
      };
    },
  });

  assert.deepEqual(listCalls, ['root-1']);
  assert.equal(folderMap.get('alpha'), 'id-alpha');
  assert.equal(folderMap.get('beta'), 'id-beta');
});

test('isRetryablePartUploadError classifies transient vs non-retryable errors', () => {
  assert.equal(isRetryablePartUploadError(new Error('Network error')), true);
  assert.equal(isRetryablePartUploadError(new ApiClientError(503, 'Unavailable')), true);
  assert.equal(isRetryablePartUploadError(new ApiClientError(429, 'Rate limit')), true);

  assert.equal(isRetryablePartUploadError(new ApiClientError(403, 'DLP blocked')), false);
  assert.equal(isRetryablePartUploadError(new ApiClientError(400, 'Bad request')), false);
  assert.equal(
    isRetryablePartUploadError(new DOMException('Upload aborted', 'AbortError')),
    false
  );
});

test('uploadPartWithRetry retries transient failures with exponential backoff and succeeds', async () => {
  const sleepDelays: number[] = [];
  let attempts = 0;

  const result = await uploadPartWithRetry(
    async () => {
      attempts += 1;
      if (attempts === 1) throw new Error('Network error');
      if (attempts === 2) throw new ApiClientError(502, 'Bad Gateway');
      return { etag: '"ok"' };
    },
    {
      maxAttempts: 3,
      baseDelayMs: 100,
      sleepFn: async (ms) => {
        sleepDelays.push(ms);
      },
    }
  );

  assert.deepEqual(result, { etag: '"ok"' });
  assert.equal(attempts, 3);
  assert.deepEqual(sleepDelays, [100, 200]);
});

test('uploadWorkspaceFile retries transient part failures and completes multipart upload', async () => {
  const bigFile = new File(['x'], 'big.bin', { type: 'application/octet-stream' });
  Object.defineProperty(bigFile, 'size', { value: MULTIPART_THRESHOLD_BYTES });

  let part1Attempts = 0;
  let completedCalled = false;
  let abortedCalled = false;

  const result = await uploadWorkspaceFile({
    folderId: 'fld-1',
    file: bigFile,
    retryOptions: {
      maxAttempts: 3,
      baseDelayMs: 1,
      sleepFn: async () => undefined,
    },
    deps: {
      apiFetchFn: (async (path: string) => {
        if (path === '/api/files/multipart/init') {
          return {
            fileId: 'file-1',
            versionId: 'ver-1',
            partSizeBytes: 50 * 1024 * 1024,
            totalParts: 2,
            parts: [
              { partNumber: 1, url: 'https://r2.example/part1' },
              { partNumber: 2, url: 'https://r2.example/part2' },
            ],
          };
        }
        if (path === '/api/files/multipart/complete') {
          completedCalled = true;
          return {
            file: {
              id: 'file-1',
              folder_id: 'fld-1',
              name: 'big.bin',
              extension: 'bin',
              mime_type: 'application/octet-stream',
              size_bytes: MULTIPART_THRESHOLD_BYTES,
              current_version_num: 1,
              classification: 'internal',
              ai_suggested_label: null,
              ai_confidence: null,
              ai_reason: null,
              updated_at: '2026-11-21T00:00:00Z',
            } satisfies FileItem,
            aiClassificationQueued: false,
          };
        }
        if (path === '/api/files/multipart/abort') {
          abortedCalled = true;
          return {};
        }
        throw new Error(`Unexpected apiFetch path: ${path}`);
      }) as typeof import('@/lib/files-api/core').apiFetch,
      putBlobFn: async (opts) => {
        if (opts.url.endsWith('/part1')) {
          part1Attempts += 1;
          if (part1Attempts < 3) {
            throw new ApiClientError(503, 'Service Unavailable');
          }
        }
        return { etag: `"etag-${opts.url.slice(-1)}"` };
      },
    },
  });

  assert.equal(part1Attempts, 3);
  assert.equal(completedCalled, true);
  assert.equal(abortedCalled, false);
  assert.equal(result.file.id, 'file-1');
});

test('uploadWorkspaceFile immediately aborts without retry on 4xx DLP error or AbortError', async () => {
  const bigFile = new File(['x'], 'dlp.bin', { type: 'application/octet-stream' });
  Object.defineProperty(bigFile, 'size', { value: MULTIPART_THRESHOLD_BYTES });

  let partAttempts = 0;
  let abortedCalled = false;

  await assert.rejects(
    () =>
      uploadWorkspaceFile({
        folderId: 'fld-1',
        file: bigFile,
        retryOptions: {
          maxAttempts: 3,
          baseDelayMs: 1,
          sleepFn: async () => undefined,
        },
        deps: {
          apiFetchFn: (async (path: string) => {
            if (path === '/api/files/multipart/init') {
              return {
                fileId: 'file-2',
                versionId: 'ver-2',
                partSizeBytes: MULTIPART_THRESHOLD_BYTES,
                totalParts: 1,
                parts: [{ partNumber: 1, url: 'https://r2.example/part1' }],
              };
            }
            if (path === '/api/files/multipart/abort') {
              abortedCalled = true;
              return {};
            }
            throw new Error(`Unexpected apiFetch path: ${path}`);
          }) as typeof import('@/lib/files-api/core').apiFetch,
          putBlobFn: async () => {
            partAttempts += 1;
            throw new ApiClientError(403, 'DLP policy denied');
          },
        },
      }),
    (err: unknown) => err instanceof ApiClientError && err.status === 403
  );

  assert.equal(partAttempts, 1);
  assert.equal(abortedCalled, true);

  // Also verify user AbortError aborts immediately without retry
  const controller = new AbortController();
  let abortAttempts = 0;
  let abortCleanupCalled = false;

  await assert.rejects(
    () =>
      uploadWorkspaceFile({
        folderId: 'fld-1',
        file: bigFile,
        signal: controller.signal,
        retryOptions: {
          maxAttempts: 3,
          baseDelayMs: 1,
          sleepFn: async () => undefined,
        },
        deps: {
          apiFetchFn: (async (path: string) => {
            if (path === '/api/files/multipart/init') {
              return {
                fileId: 'file-3',
                versionId: 'ver-3',
                partSizeBytes: MULTIPART_THRESHOLD_BYTES,
                totalParts: 1,
                parts: [{ partNumber: 1, url: 'https://r2.example/part1' }],
              };
            }
            if (path === '/api/files/multipart/abort') {
              abortCleanupCalled = true;
              return {};
            }
            throw new Error(`Unexpected apiFetch path: ${path}`);
          }) as typeof import('@/lib/files-api/core').apiFetch,
          putBlobFn: async () => {
            abortAttempts += 1;
            controller.abort();
            throw new DOMException('Upload aborted', 'AbortError');
          },
        },
      }),
    (err: unknown) => err instanceof DOMException && err.name === 'AbortError'
  );

  assert.equal(abortAttempts, 1);
  assert.equal(abortCleanupCalled, true);
});

test('uploadWorkspaceFile preserves expectedBaseVersionId/targetFileId below 100 MiB and fails closed at/above 100 MiB', async () => {
  let singleInitBody: Record<string, unknown> = {};
  const underThresholdFile = new File(['x'], 'under.bin', {
    type: 'application/octet-stream',
  });
  Object.defineProperty(underThresholdFile, 'size', {
    value: MULTIPART_THRESHOLD_BYTES - 1,
  });

  await uploadWorkspaceFile({
    folderId: 'fld-1',
    file: underThresholdFile,
    conflictPolicy: 'new_version',
    expectedBaseVersionId: 'ver-base-1',
    targetFileId: 'file-target-1',
    deps: {
      apiFetchFn: (async (path: string, init?: RequestInit) => {
        if (path === '/api/files/upload-init') {
          singleInitBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return {
            fileId: 'file-target-1',
            versionId: 'ver-new-2',
            uploadUrl: '/api/files/upload-put/sess-1',
          };
        }
        if (path === '/api/files/upload-complete') {
          return { file: { id: 'file-target-1', name: 'under.bin' } };
        }
        throw new Error(`Unexpected path: ${path}`);
      }) as typeof import('@/lib/files-api/core').apiFetch,
      putBlobFn: async () => ({ etag: 'etag-1' }),
    },
  });

  assert.equal(singleInitBody.expectedBaseVersionId, 'ver-base-1');
  assert.equal(singleInitBody.targetFileId, 'file-target-1');

  const atThresholdFile = new File(['x'], 'at-limit.bin', {
    type: 'application/octet-stream',
  });
  Object.defineProperty(atThresholdFile, 'size', {
    value: MULTIPART_THRESHOLD_BYTES,
  });
  let multipartCalled = false;

  await assert.rejects(
    () =>
      uploadWorkspaceFile({
        folderId: 'fld-1',
        file: atThresholdFile,
        conflictPolicy: 'new_version',
        expectedBaseVersionId: 'ver-base-1',
        targetFileId: 'file-target-1',
        deps: {
          apiFetchFn: (async (path: string) => {
            if (path === '/api/files/multipart/init') {
              multipartCalled = true;
            }
            throw new Error(`Should not call ${path}`);
          }) as typeof import('@/lib/files-api/core').apiFetch,
          putBlobFn: async () => ({ etag: 'etag-1' }),
        },
      }),
    /expectedBaseVersionId/
  );
  assert.equal(multipartCalled, false);
});

function makeFileItem(overrides: Partial<FileItem> = {}): FileItem {
  return {
    id: 'file-1',
    folder_id: 'fld-1',
    name: 'spec.pdf',
    extension: 'pdf',
    mime_type: 'application/pdf',
    size_bytes: 128,
    current_version_num: 2,
    meta_version: 2,
    classification: 'internal',
    ai_suggested_label: null,
    ai_confidence: null,
    ai_reason: null,
    updated_at: '2026-12-28T00:00:00Z',
    ...overrides,
  };
}

test('capture + resolve skips lookup for fail policy and uses cached current_version_id directly', async () => {
  const failSnap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'spec.pdf',
    conflictPolicy: 'fail',
    directoryFiles: [makeFileItem({ current_version_id: 'ver-2' })],
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(failSnap, { baseLookupState: 'resolved' });

  const cachedSnap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    directoryFiles: [makeFileItem({ current_version_id: 'ver-2', current_version_num: 2 })],
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(cachedSnap, {
    baseLookupState: 'resolved',
    targetFileId: 'file-1',
    observedVersionNum: 2,
    expectedBaseVersionId: 'ver-2',
  });

  const resolved = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    snapshot: cachedSnap,
    listFolderChildrenFn: async () => {
      throw new Error('should not be called');
    },
    listFileVersionsFn: async () => {
      throw new Error('should not be called');
    },
  });
  assert.deepEqual(resolved, cachedSnap);
});

test('P1-1: observed V2 without current_version_id retains V2 target across failed lookup & concurrent V3 update', async () => {
  const captured = captureObservedBaseSnapshotFromDirectory({
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    directoryFiles: [
      makeFileItem({ id: 'file-1', current_version_num: 2, current_version_id: null }),
    ],
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(captured, {
    baseLookupState: 'pending_id_for_observed_target',
    targetFileId: 'file-1',
    observedVersionNum: 2,
  });

  // First attempt fails (network error / abort).
  await assert.rejects(
    () =>
      resolveBaseForQueueSnapshot({
        targetFolderId: 'fld-1',
        fileName: 'spec.pdf',
        conflictPolicy: 'new_version',
        snapshot: captured,
        listFileVersionsFn: async () => {
          throw new Error('transient network failure');
        },
      }),
    /transient network failure/
  );

  // Retry reuses the captured snapshot even though the server now has V3 as current!
  const retryResolved = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    snapshot: captured,
    listFileVersionsFn: async (): Promise<FileVersionListResponse> => ({
      versions: [
        {
          id: 'ver-3',
          versionNum: 3,
          sizeBytes: 256,
          mimeType: 'application/pdf',
          uploadedBy: 'u-1',
          uploadedByName: 'Alice',
          createdAt: '2026-12-28T00:01:00Z',
          uploadStatus: 'completed',
          isCurrent: true,
        },
        {
          id: 'ver-2',
          versionNum: 2,
          sizeBytes: 128,
          mimeType: 'application/pdf',
          uploadedBy: 'u-1',
          uploadedByName: 'Alice',
          createdAt: '2026-12-28T00:00:00Z',
          uploadStatus: 'completed',
          isCurrent: false,
        },
      ],
      nextCursor: null,
      hasMore: false,
    }),
  });
  assert.deepEqual(retryResolved, {
    baseLookupState: 'resolved',
    targetFileId: 'file-1',
    observedVersionNum: 2,
    expectedBaseVersionId: 'ver-2',
  });

  // If observed versionNum is no longer present, NEVER adopt V3.
  const noMatch = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    snapshot: {
      baseLookupState: 'pending_id_for_observed_target',
      targetFileId: 'file-1',
      observedVersionNum: 1,
    },
    listFileVersionsFn: async (): Promise<FileVersionListResponse> => ({
      versions: [
        {
          id: 'ver-3',
          versionNum: 3,
          sizeBytes: 256,
          mimeType: 'application/pdf',
          uploadedBy: 'u-1',
          uploadedByName: 'Alice',
          createdAt: '2026-12-28T00:01:00Z',
          uploadStatus: 'completed',
          isCurrent: true,
        },
      ],
      nextCursor: null,
      hasMore: false,
    }),
  });
  assert.deepEqual(noMatch, {
    baseLookupState: 'resolved',
    targetFileId: 'file-1',
    observedVersionNum: 1,
  });
});

test('P1-2: normalizeFileVersionListResponse and resolver accept real OLTP { versionId, versionNum } DTOs', async () => {
  const oltpPayload = {
    versions: [
      {
        versionId: 'ver-oltp-3',
        versionNum: 3,
        sizeBytes: 256,
        mimeType: 'application/pdf',
        createdBy: 'u-1',
        createdAt: '2026-12-28T00:01:00Z',
        isCurrent: true,
      },
      {
        versionId: 'ver-oltp-2',
        versionNum: 2,
        sizeBytes: 128,
        mimeType: 'application/pdf',
        createdBy: 'u-1',
        createdAt: '2026-12-28T00:00:00Z',
        isCurrent: false,
      },
    ],
    nextCursor: null,
    hasMore: false,
  };
  const normalized = normalizeFileVersionListResponse(oltpPayload);
  assert.equal(normalized.versions[0].id, 'ver-oltp-3');
  assert.equal(normalized.versions[1].id, 'ver-oltp-2');

  const resolvedFromRaw = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'spec.pdf',
    conflictPolicy: 'new_version',
    snapshot: {
      baseLookupState: 'pending_id_for_observed_target',
      targetFileId: 'file-1',
      observedVersionNum: 2,
    },
    listFileVersionsFn: async () =>
      oltpPayload as unknown as FileVersionListResponse,
  });
  assert.deepEqual(resolvedFromRaw, {
    baseLookupState: 'resolved',
    targetFileId: 'file-1',
    observedVersionNum: 2,
    expectedBaseVersionId: 'ver-oltp-2',
  });
});

test('P2-1: applyDeltaChangesToCache updates current_version_num and current_version_id on file.update', () => {
  const filesById = new Map<string, FileItem>([
    [
      'file-1',
      makeFileItem({
        id: 'file-1',
        name: 'old.pdf',
        current_version_num: 1,
        meta_version: 1,
        current_version_id: 'ver-old-1',
      }),
    ],
  ]);
  const foldersById = new Map<string, FolderSummary>();
  const directoriesByKey = new Map();

  const deltaCtx = {
    userId: 'u-1',
    foldersById,
    filesById,
    directoriesByKey,
    rootFolderIds: [],
    pinnedFolderIds: [],
    activeDirKey: 'fld-1',
    setActiveDirectoryNotice: () => undefined,
    evictSubtreeFromCache: () => false,
    bootstrapForce: () => undefined,
    upsertFolderInCache: () => undefined,
    upsertFileInCache: (f: FileItem) => {
      filesById.set(f.id, f);
    },
  };

  // P2-A: Edge metadata-only file.update (metaVersion only, no currentVersionNum/currentVersionId)
  // MUST preserve current_version_num and current_version_id!
  applyDeltaChangesToCache(
    [
      {
        seq: 2,
        entityType: 'file',
        entityId: 'file-1',
        folderId: 'fld-1',
        targetUserId: null,
        action: 'file.update',
        payload: {
          folderId: 'fld-1',
          name: 'edge-renamed.pdf',
          metaVersion: 5,
          updatedAt: '2026-12-28T00:04:00Z',
        },
        createdAt: '2026-12-28T00:04:00Z',
      },
    ],
    deltaCtx
  );

  const afterEdgeUpdate = filesById.get('file-1')!;
  assert.equal(afterEdgeUpdate.name, 'edge-renamed.pdf');
  assert.equal(afterEdgeUpdate.meta_version, 5);
  assert.equal(afterEdgeUpdate.current_version_num, 1);
  assert.equal(afterEdgeUpdate.current_version_id, 'ver-old-1');

  // OLTP file.update with currentVersionNum (and no currentVersionId) advances version_num & clears stale version_id.
  applyDeltaChangesToCache(
    [
      {
        seq: 3,
        entityType: 'file',
        entityId: 'file-1',
        folderId: 'fld-1',
        targetUserId: null,
        action: 'file.update',
        payload: {
          folderId: 'fld-1',
          name: 'renamed.pdf',
          currentVersionNum: 2,
          metaVersion: 2,
          updatedAt: '2026-12-28T00:05:00Z',
        },
        createdAt: '2026-12-28T00:05:00Z',
      },
    ],
    deltaCtx
  );

  const afterNoVerId = filesById.get('file-1')!;
  assert.equal(afterNoVerId.name, 'renamed.pdf');
  assert.equal(afterNoVerId.current_version_num, 2);
  assert.equal(afterNoVerId.meta_version, 2);
  assert.equal(afterNoVerId.current_version_id, null);

  applyDeltaChangesToCache(
    [
      {
        seq: 4,
        entityType: 'file',
        entityId: 'file-1',
        folderId: 'fld-1',
        targetUserId: null,
        action: 'file.update',
        payload: {
          folderId: 'fld-1',
          name: 'renamed-2.pdf',
          currentVersionNum: 3,
          currentVersionId: 'ver-new-3',
          metaVersion: 3,
          updatedAt: '2026-12-28T00:06:00Z',
        },
        createdAt: '2026-12-28T00:06:00Z',
      },
    ],
    deltaCtx
  );

  const afterWithVerId = filesById.get('file-1')!;
  assert.equal(afterWithVerId.current_version_num, 3);
  assert.equal(afterWithVerId.current_version_id, 'ver-new-3');
});

test('P2-2 & P3-1: paginated scan starts at cursor=null (ignores sorted cursor), skips optimistic rows, and errors on page cap', async () => {
  const sortedSnap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'target.pdf',
    conflictPolicy: 'new_version',
    directoryFiles: [
      makeFileItem({
        id: 'pending:1',
        name: 'target.pdf',
        optimistic: true,
        current_version_id: 'wrong-opt',
      }),
      makeFileItem({
        id: 'file-opt',
        name: 'target.pdf',
        optimistic: true,
        current_version_id: 'wrong-opt-2',
      }),
    ],
    directoryExistsInCache: true,
    directoryNextCursor: 'sorted-cursor-xyz',
  });
  assert.deepEqual(sortedSnap, { baseLookupState: 'pending_folder_scan' });

  const seenCursors: Array<string | null | undefined> = [];
  const foundOnPage2 = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'target.pdf',
    conflictPolicy: 'new_version',
    snapshot: sortedSnap,
    listFolderChildrenFn: async (_fid, cursor): Promise<FolderChildrenResponse> => {
      seenCursors.push(cursor);
      if (!cursor) {
        return {
          folder: null,
          effectiveRole: 'editor',
          folders: [],
          files: [makeFileItem({ id: 'file-other', name: 'other.pdf' })],
          nextCursor: 'default-cur-2',
        };
      }
      return {
        folder: null,
        effectiveRole: 'editor',
        folders: [],
        files: [
          makeFileItem({
            id: 'file-real',
            name: 'target.pdf',
            current_version_num: 7,
            current_version_id: 'ver-real-7',
          }),
        ],
        nextCursor: null,
      };
    },
  });
  assert.deepEqual(seenCursors, [null, 'default-cur-2']);
  assert.deepEqual(foundOnPage2, {
    baseLookupState: 'resolved',
    targetFileId: 'file-real',
    observedVersionNum: 7,
    expectedBaseVersionId: 'ver-real-7',
  });

  // P1-A: pending_folder_scan persists observed target BEFORE listFileVersions so a
  // failed or aborted lookup retries strictly against V2 instead of re-scanning to V3.
  let persistedSnap: import('@/lib/use-file-dropzone-uploader').ObservedBaseVersionSnapshot | undefined;
  await assert.rejects(
    () =>
      resolveBaseForQueueSnapshot({
        targetFolderId: 'fld-1',
        fileName: 'scanned.pdf',
        conflictPolicy: 'new_version',
        snapshot: { baseLookupState: 'pending_folder_scan' },
        onSnapshotChange: (next) => {
          persistedSnap = next;
        },
        listFolderChildrenFn: async (): Promise<FolderChildrenResponse> => ({
          folder: null,
          effectiveRole: 'editor',
          folders: [],
          files: [
            makeFileItem({
              id: 'file-scan',
              name: 'scanned.pdf',
              current_version_num: 2,
              current_version_id: null,
            }),
          ],
          nextCursor: null,
        }),
        listFileVersionsFn: async () => {
          throw new Error('transient version lookup failure');
        },
      }),
    /transient version lookup failure/
  );
  assert.deepEqual(persistedSnap, {
    baseLookupState: 'pending_id_for_observed_target',
    targetFileId: 'file-scan',
    observedVersionNum: 2,
  });

  // Retrying with persistedSnap MUST NOT re-scan folders and MUST resolve strictly V2 even when V3 exists.
  let rescanCalls = 0;
  const retryFromScan = await resolveBaseForQueueSnapshot({
    targetFolderId: 'fld-1',
    fileName: 'scanned.pdf',
    conflictPolicy: 'new_version',
    snapshot: persistedSnap!,
    listFolderChildrenFn: async () => {
      rescanCalls += 1;
      throw new Error('must not re-scan folder');
    },
    listFileVersionsFn: async (): Promise<FileVersionListResponse> => ({
      versions: [
        {
          id: 'ver-3',
          versionNum: 3,
          sizeBytes: 256,
          mimeType: 'application/pdf',
          uploadedBy: 'u-1',
          uploadedByName: 'Alice',
          createdAt: '2026-12-28T00:01:00Z',
          uploadStatus: 'completed',
          isCurrent: true,
        },
        {
          id: 'ver-2',
          versionNum: 2,
          sizeBytes: 128,
          mimeType: 'application/pdf',
          uploadedBy: 'u-1',
          uploadedByName: 'Alice',
          createdAt: '2026-12-28T00:00:00Z',
          uploadStatus: 'completed',
          isCurrent: false,
        },
      ],
      nextCursor: null,
      hasMore: false,
    }),
  });
  assert.equal(rescanCalls, 0);
  assert.deepEqual(retryFromScan, {
    baseLookupState: 'resolved',
    targetFileId: 'file-scan',
    observedVersionNum: 2,
    expectedBaseVersionId: 'ver-2',
  });

  // P3-1: Reaching maxScanPages while nextCursor is still non-null throws instead of returning resolved empty.
  await assert.rejects(
    () =>
      resolveBaseForQueueSnapshot({
        targetFolderId: 'fld-1',
        fileName: 'on-page-51.pdf',
        conflictPolicy: 'new_version',
        snapshot: { baseLookupState: 'pending_folder_scan' },
        maxScanPages: 2,
        listFolderChildrenFn: async (_fid, cursor): Promise<FolderChildrenResponse> => ({
          folder: null,
          effectiveRole: 'editor',
          folders: [],
          files: [],
          nextCursor: cursor ? 'cur-3' : 'cur-2',
        }),
      }),
    /ファイル数が多すぎる/
  );
});

test('PR #84 Edge multipart coexistence: >= 100 MiB new_version skips single-PUT preconditions and reaches /api/files/multipart/init', async () => {
  const snap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'large.bin',
    conflictPolicy: 'new_version',
    sizeBytes: MULTIPART_THRESHOLD_BYTES,
    directoryFiles: [
      makeFileItem({
        id: 'file-large-1',
        name: 'large.bin',
        current_version_num: 3,
        current_version_id: 'ver-large-3',
      }),
    ],
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(snap, { baseLookupState: 'resolved' });

  const largeFile = new File(['x'], 'large.bin', { type: 'application/octet-stream' });
  Object.defineProperty(largeFile, 'size', { value: MULTIPART_THRESHOLD_BYTES });
  let multipartInitBody: Record<string, unknown> | undefined;

  await uploadWorkspaceFile({
    folderId: 'fld-edge-1',
    file: largeFile,
    conflictPolicy: 'new_version',
    targetFileId: snap.targetFileId,
    expectedBaseVersionId: snap.expectedBaseVersionId,
    deps: {
      apiFetchFn: (async (path: string, init?: RequestInit) => {
        if (path === '/api/files/multipart/init') {
          multipartInitBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return {
            fileId: 'file-large-1',
            versionId: 'ver-large-4',
            partSizeBytes: MULTIPART_THRESHOLD_BYTES,
            totalParts: 1,
            parts: [{ partNumber: 1, url: 'https://upload.example.test/part-1' }],
          };
        }
        if (path === '/api/files/multipart/complete') {
          return { file: { id: 'file-large-1', name: 'large.bin' } };
        }
        throw new Error(`Unexpected path: ${path}`);
      }) as typeof import('@/lib/files-api/core').apiFetch,
      putBlobFn: async () => ({ etag: 'etag-part-1' }),
    },
  });

  assert.equal(multipartInitBody?.conflictPolicy, 'new_version');
  assert.equal('targetFileId' in (multipartInitBody ?? {}), false);
  assert.equal('expectedBaseVersionId' in (multipartInitBody ?? {}), false);
});
