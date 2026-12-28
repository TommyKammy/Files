import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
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
  buildReappliedSnapshotFromConflict,
  buildRetrySnapshotForQueueItem,
  canRetryUploadItem,
  canStartNewVersionUpload,
  captureObservedBaseSnapshotFromDirectory,
  classifyUploadVersionConflict,
  executeGuardedUploadTask,
  inspectLatestUploadConflictTarget,
  invalidateQueueOnDemotion,
  invalidateQueueOnFolderChange,
  isUploadSessionActive,
  resolveBaseForQueueSnapshot,
  resolveFolderRetryCatchTransition,
  shouldSyncDeltaOnUploadFailure,
  transitionUploadFailureQueueItem,
  type UploadQueueItem,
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

test('PR #47 PR 2/2: 100 MiB boundary capture and retry snapshot preserve preconditions below threshold and skip at threshold', () => {
  const dirFiles = [
    makeFileItem({
      id: 'file-boundary-1',
      name: 'boundary.bin',
      current_version_num: 4,
      current_version_id: 'ver-boundary-4',
    }),
  ];
  // Independent literal byte boundaries so changing MULTIPART_THRESHOLD_BYTES fails immediately.
  const belowThreshold = 104_857_599;
  const atThreshold = 104_857_600;
  assert.equal(MULTIPART_THRESHOLD_BYTES, 104_857_600);

  // Initial capture
  const belowSnap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'boundary.bin',
    conflictPolicy: 'new_version',
    sizeBytes: belowThreshold,
    directoryFiles: dirFiles,
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(belowSnap, {
    baseLookupState: 'resolved',
    targetFileId: 'file-boundary-1',
    observedVersionNum: 4,
    expectedBaseVersionId: 'ver-boundary-4',
  });

  const atSnap = captureObservedBaseSnapshotFromDirectory({
    fileName: 'boundary.bin',
    conflictPolicy: 'new_version',
    sizeBytes: atThreshold,
    directoryFiles: dirFiles,
    directoryExistsInCache: true,
    directoryNextCursor: null,
  });
  assert.deepEqual(atSnap, { baseLookupState: 'resolved' });

  // Retry (folderResolved: true) preserves < 100 MiB snapshot and skips >= 100 MiB preconditions
  assert.deepEqual(
    buildRetrySnapshotForQueueItem({
      folderResolved: true,
      conflictPolicy: 'new_version',
      sizeBytes: belowThreshold,
      fileName: 'boundary.bin',
      ...belowSnap,
    }),
    belowSnap
  );
  assert.deepEqual(
    buildRetrySnapshotForQueueItem({
      folderResolved: true,
      conflictPolicy: 'new_version',
      sizeBytes: atThreshold,
      fileName: 'boundary.bin',
      baseLookupState: 'resolved',
      targetFileId: 'file-boundary-1',
      observedVersionNum: 4,
      expectedBaseVersionId: 'ver-boundary-4',
    }),
    { baseLookupState: 'resolved' }
  );

  // Retry (folderResolved: false, pending_folder_scan) captures below threshold, skips at threshold
  assert.deepEqual(
    buildRetrySnapshotForQueueItem(
      {
        folderResolved: false,
        conflictPolicy: 'new_version',
        sizeBytes: belowThreshold,
        fileName: 'boundary.bin',
        baseLookupState: 'pending_folder_scan',
      },
      { files: dirFiles, existsInCache: true, nextCursor: null }
    ),
    belowSnap
  );
  assert.deepEqual(
    buildRetrySnapshotForQueueItem(
      {
        folderResolved: false,
        conflictPolicy: 'new_version',
        sizeBytes: atThreshold,
        fileName: 'boundary.bin',
        baseLookupState: 'pending_folder_scan',
      },
      { files: dirFiles, existsInCache: true, nextCursor: null }
    ),
    { baseLookupState: 'resolved' }
  );
});

test('PR #47 PR 2/2: classifyUploadVersionConflict enforces new_version, canUploadVersion, and < 100 MiB guards', () => {
  const baseConflict = new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
    currentVersionId: 'ver-9',
  });
  assert.deepEqual(
    classifyUploadVersionConflict(baseConflict, {
      conflictPolicy: 'new_version',
      canUploadVersion: true,
      sizeBytes: 100,
    }),
    { kind: 'base_version_conflict', serverCurrentVersionId: 'ver-9' }
  );

  assert.deepEqual(
    classifyUploadVersionConflict(
      new ApiClientError(400, 'required', 'EXPECTED_VERSION_REQUIRED'),
      { conflictPolicy: 'new_version', canUploadVersion: true, sizeBytes: 100 }
    ),
    { kind: 'version_required' }
  );

  assert.deepEqual(
    classifyUploadVersionConflict(
      new ApiClientError(409, 'commit conflict', 'FILE_CONFLICT'),
      { conflictPolicy: 'new_version', canUploadVersion: true, sizeBytes: 100 }
    ),
    { kind: 'file_conflict_during_commit' }
  );

  // Guard rails: never escalate under fail, !canUploadVersion, >= 100 MiB, or unrelated errors
  assert.equal(
    classifyUploadVersionConflict(baseConflict, {
      conflictPolicy: 'fail',
      canUploadVersion: true,
      sizeBytes: 100,
    }),
    null
  );
  assert.equal(
    classifyUploadVersionConflict(baseConflict, {
      conflictPolicy: 'new_version',
      canUploadVersion: false,
      sizeBytes: 100,
    }),
    null
  );
  assert.equal(
    classifyUploadVersionConflict(baseConflict, {
      conflictPolicy: 'new_version',
      canUploadVersion: true,
      sizeBytes: MULTIPART_THRESHOLD_BYTES,
    }),
    null
  );
  assert.equal(
    classifyUploadVersionConflict(new ApiClientError(403, 'denied', 'FORBIDDEN'), {
      conflictPolicy: 'new_version',
      canUploadVersion: true,
      sizeBytes: 100,
    }),
    null
  );
  assert.equal(
    classifyUploadVersionConflict(new Error('network'), {
      conflictPolicy: 'new_version',
      canUploadVersion: true,
      sizeBytes: 100,
    }),
    null
  );
});

test('PR #47 PR 2/2: inspectLatestUploadConflictTarget handles OLTP, Edge fallback, deletion, and fail-closed errors', async () => {
  // 1. OLTP direct current_version_id
  const oltp = await inspectLatestUploadConflictTarget({
    targetFolderId: 'fld-1',
    fileName: 'report.pdf',
    listFolderChildrenFn: async (): Promise<FolderChildrenResponse> => ({
      folder: null,
      effectiveRole: 'editor',
      folders: [],
      files: [
        makeFileItem({
          id: 'file-oltp-2',
          name: 'report.pdf',
          current_version_num: 5,
          current_version_id: 'ver-oltp-5',
          size_bytes: 2048,
          updated_at: '2026-12-28T07:00:00.000Z',
        }),
      ],
      nextCursor: null,
    }),
  });
  assert.deepEqual(oltp, {
    exists: true,
    fileId: 'file-oltp-2',
    versionId: 'ver-oltp-5',
    versionNum: 5,
    sizeBytes: 2048,
    updatedAt: '2026-12-28T07:00:00.000Z',
  });

  // 2. Edge fallback via listFileVersions when current_version_id is absent
  const edge = await inspectLatestUploadConflictTarget({
    targetFolderId: 'fld-1',
    fileName: 'recreated.pdf',
    listFolderChildrenFn: async (): Promise<FolderChildrenResponse> => ({
      folder: null,
      effectiveRole: 'editor',
      folders: [],
      files: [
        makeFileItem({
          id: 'file-new-id',
          name: 'recreated.pdf',
          current_version_num: 2,
          size_bytes: 512,
          updated_at: '2026-12-28T07:05:00.000Z',
        }),
      ],
      nextCursor: null,
    }),
    listFileVersionsFn: async (): Promise<FileVersionListResponse> => ({
      versions: [
        {
          id: 'ver-edge-2',
          versionNum: 2,
          sizeBytes: 512,
          mimeType: 'application/pdf',
          createdAt: '2026-12-28T07:05:00.000Z',
          isCurrent: true,
        } as FileVersionListResponse['versions'][number],
      ],
      nextCursor: null,
      hasMore: false,
    }),
  });
  assert.deepEqual(edge, {
    exists: true,
    fileId: 'file-new-id',
    versionId: 'ver-edge-2',
    versionNum: 2,
    sizeBytes: 512,
    updatedAt: '2026-12-28T07:05:00.000Z',
  });

  // 3. Deleted/moved file returns exists: false
  const missing = await inspectLatestUploadConflictTarget({
    targetFolderId: 'fld-1',
    fileName: 'gone.pdf',
    listFolderChildrenFn: async (): Promise<FolderChildrenResponse> => ({
      folder: null,
      effectiveRole: 'editor',
      folders: [],
      files: [],
      nextCursor: null,
    }),
  });
  assert.deepEqual(missing, { exists: false });

  // 4. Exceeding maxScanPages throws fail-closed
  await assert.rejects(
    () =>
      inspectLatestUploadConflictTarget({
        targetFolderId: 'fld-1',
        fileName: 'deep.pdf',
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

  // 5. Edge missing versionId throws fail-closed
  await assert.rejects(
    () =>
      inspectLatestUploadConflictTarget({
        targetFolderId: 'fld-1',
        fileName: 'no-ver-id.pdf',
        listFolderChildrenFn: async (): Promise<FolderChildrenResponse> => ({
          folder: null,
          effectiveRole: 'editor',
          folders: [],
          files: [
            makeFileItem({
              id: 'file-nover',
              name: 'no-ver-id.pdf',
              current_version_num: 3,
            }),
          ],
          nextCursor: null,
        }),
        listFileVersionsFn: async (): Promise<FileVersionListResponse> => ({
          versions: [],
          nextCursor: null,
          hasMore: false,
        }),
      }),
    /バージョン ID を取得できませんでした/
  );
});

test('PR #47 PR 2/2: buildReappliedSnapshotFromConflict gates re-upload behind loaded server inspection', () => {
  assert.equal(buildReappliedSnapshotFromConflict(undefined), null);
  assert.equal(
    buildReappliedSnapshotFromConflict({
      kind: 'base_version_conflict',
      latestLoaded: false,
      loadingLatest: false,
      latestFileId: 'f1',
      latestVersionId: 'v2',
    }),
    null
  );
  assert.equal(
    buildReappliedSnapshotFromConflict({
      kind: 'base_version_conflict',
      latestLoaded: true,
      loadingLatest: true,
      latestFileId: 'f1',
      latestVersionId: 'v2',
    }),
    null
  );
  assert.equal(
    buildReappliedSnapshotFromConflict({
      kind: 'base_version_conflict',
      latestLoaded: true,
      loadingLatest: false,
      latestFileId: 'f1',
    }),
    null
  );
  assert.deepEqual(
    buildReappliedSnapshotFromConflict({
      kind: 'base_version_conflict',
      latestLoaded: true,
      loadingLatest: false,
      latestFileId: 'f1',
      latestVersionId: 'v2',
      latestVersionNum: 2,
    }),
    {
      baseLookupState: 'resolved',
      targetFileId: 'f1',
      observedVersionNum: 2,
      expectedBaseVersionId: 'v2',
    }
  );
  assert.deepEqual(
    buildReappliedSnapshotFromConflict({
      kind: 'base_version_conflict',
      latestLoaded: true,
      loadingLatest: false,
      fileNoLongerExists: true,
    }),
    { baseLookupState: 'resolved' }
  );

  // R3-01: Prevent silent reapply when original file F1 was replaced by same-named F2
  assert.equal(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'base_version_conflict',
        latestLoaded: true,
        loadingLatest: false,
        targetFileReplaced: true,
        latestFileId: 'F2',
        latestVersionId: 'vB',
        latestVersionNum: 1,
      },
      'F1'
    ),
    null
  );
  assert.equal(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'base_version_conflict',
        latestLoaded: true,
        loadingLatest: false,
        latestFileId: 'F2',
        latestVersionId: 'vB',
        latestVersionNum: 1,
      },
      'F1'
    ),
    null
  );
  // Same file F1 -> F1 and previously unknown (undefined) -> F2 are allowed
  assert.deepEqual(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'base_version_conflict',
        latestLoaded: true,
        loadingLatest: false,
        latestFileId: 'F1',
        latestVersionId: 'v2',
        latestVersionNum: 2,
      },
      'F1'
    ),
    {
      baseLookupState: 'resolved',
      targetFileId: 'F1',
      observedVersionNum: 2,
      expectedBaseVersionId: 'v2',
    }
  );
  assert.deepEqual(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'version_required',
        latestLoaded: true,
        loadingLatest: false,
        latestFileId: 'F2',
        latestVersionId: 'vB',
        latestVersionNum: 1,
      },
      undefined
    ),
    {
      baseLookupState: 'resolved',
      targetFileId: 'F2',
      observedVersionNum: 1,
      expectedBaseVersionId: 'vB',
    }
  );

  assert.equal(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'version_required',
        latestLoaded: true,
        loadingLatest: false,
        latestFileId: 'F2',
        latestVersionId: 'vB',
        latestVersionNum: 1,
      },
      'F1'
    ),
    null
  );

  // R4-01: Simulate F1 -> fileNoLongerExists -> re-upload as new file (targetFileId cleared,
  // immutable originalTargetFileId stays 'F1') -> 400 EXPECTED_VERSION_REQUIRED -> F2 discovered.
  const afterGoneSnapshot = buildReappliedSnapshotFromConflict(
    {
      kind: 'base_version_conflict',
      latestLoaded: true,
      loadingLatest: false,
      fileNoLongerExists: true,
      targetFileReplaced: false,
    },
    'F1'
  );
  assert.deepEqual(afterGoneSnapshot, { baseLookupState: 'resolved' });
  const pinnedOriginalTargetId = 'F1';
  assert.equal(
    buildReappliedSnapshotFromConflict(
      {
        kind: 'version_required',
        latestLoaded: true,
        loadingLatest: false,
        targetFileReplaced: true,
        latestFileId: 'F2',
        latestVersionId: 'F2v1',
        latestVersionNum: 1,
      },
      pinnedOriginalTargetId
    ),
    null
  );

  // Confirm use-file-dropzone-uploader tracks immutable originalTargetFileId across all paths
  const hookSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/lib/use-file-dropzone-uploader.ts'),
    'utf8'
  );
  assert.match(hookSrc, /originalTargetFileId\?: string;/);
  assert.match(hookSrc, /item\.originalTargetFileId \?\? item\.targetFileId/);

  // R3-03: ensureFolderTree catch always leaves uploading state
  assert.equal(
    resolveFolderRetryCatchTransition({
      aborted: false,
      sessionActive: false,
      err: new Error('folder failed'),
    }).status,
    'error'
  );
  assert.equal(
    resolveFolderRetryCatchTransition({
      aborted: true,
      sessionActive: false,
      err: new Error('aborted'),
    }).status,
    'cancelled'
  );
  assert.match(
    resolveFolderRetryCatchTransition({
      aborted: false,
      sessionActive: true,
      err: new Error('quota'),
    }).errorMessage,
    /quota/
  );

  // R3-06: shouldSyncDeltaOnUploadFailure runs synchronously outside setQueue updater
  assert.equal(
    shouldSyncDeltaOnUploadFailure(
      new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT'),
      { conflictPolicy: 'new_version', canUploadVersion: true, sizeBytes: 100 }
    ),
    true
  );
  assert.equal(
    shouldSyncDeltaOnUploadFailure(
      new DOMException('aborted', 'AbortError'),
      { conflictPolicy: 'new_version', canUploadVersion: true, sizeBytes: 100 }
    ),
    false
  );
  assert.equal(
    shouldSyncDeltaOnUploadFailure(
      new ApiClientError(409, 'exists', 'FILE_CONFLICT'),
      { conflictPolicy: 'fail', canUploadVersion: true, sizeBytes: 100 }
    ),
    false
  );

  const dropzoneSrc = fs.readFileSync(
    path.join(process.cwd(), 'src/components/FileDropzoneUploader.tsx'),
    'utf8'
  );
  assert.match(dropzoneSrc, /!item\.conflictInfo\.targetFileReplaced/);
});

test('PR #47 PR 2/2 R2: upload conflict transitions, demotion retry blocking, and folder-switch isolation', () => {
  const makeQueueItem = (overrides: Partial<UploadQueueItem> = {}): UploadQueueItem => ({
    localId: 'local-1',
    originFolderId: 'fld-A',
    fileName: 'spec.pdf',
    folderResolved: true,
    conflictPolicy: 'new_version',
    baseLookupState: 'resolved',
    targetFileId: 'file-1',
    observedVersionNum: 1,
    expectedBaseVersionId: 'ver-1',
    file: new File(['hello'], 'spec.pdf', { type: 'application/pdf' }),
    targetFolderId: 'fld-A',
    sizeBytes: 100,
    mode: 'single',
    status: 'uploading',
    percent: 10,
    controller: new AbortController(),
    ...overrides,
  });

  // Real failure transition enters `conflict` + triggers delta sync when folder & role match.
  const conflictErr = new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
    currentVersionId: 'ver-2',
  });
  const entered = transitionUploadFailureQueueItem(makeQueueItem(), conflictErr, {
    conflictPolicy: 'new_version',
    canUploadVersion: true,
    currentFolderId: 'fld-A',
  });
  assert.equal(entered.shouldSyncDelta, true);
  assert.equal(entered.nextItem.status, 'conflict');
  assert.equal(entered.nextItem.conflictInfo?.kind, 'base_version_conflict');
  assert.equal(entered.nextItem.conflictInfo?.serverCurrentVersionId, 'ver-2');
  assert.equal(entered.nextItem.conflictInfo?.latestLoaded, false);

  // P2 #2: Demotion after conflict prevents retry of `new_version`, blocks start guard, and invalidates inspected conflict.
  const errorAfterDemotion = transitionUploadFailureQueueItem(makeQueueItem(), conflictErr, {
    conflictPolicy: 'new_version',
    canUploadVersion: false,
    currentFolderId: 'fld-A',
  });
  assert.equal(errorAfterDemotion.nextItem.status, 'error');
  assert.equal(
    canRetryUploadItem(errorAfterDemotion.nextItem, {
      disabled: false,
      canUploadVersion: false,
      currentFolderId: 'fld-A',
    }),
    false
  );
  assert.equal(canStartNewVersionUpload('new_version', false), false);
  assert.equal(canStartNewVersionUpload('fail', false), true);
  assert.equal(
    invalidateQueueOnDemotion([entered.nextItem])[0]?.status,
    'error'
  );
  assert.equal(
    invalidateQueueOnDemotion([entered.nextItem])[0]?.conflictInfo,
    undefined
  );

  // P2 #3: Folder switch drops originFolderId !== nextFolderId conflicts and blocks cross-folder retry/reapply.
  const arrivedAfterSwitch = transitionUploadFailureQueueItem(makeQueueItem(), conflictErr, {
    conflictPolicy: 'new_version',
    canUploadVersion: true,
    currentFolderId: 'fld-B',
  });
  assert.equal(arrivedAfterSwitch.nextItem.status, 'error');
  assert.equal(arrivedAfterSwitch.nextItem.conflictInfo, undefined);
  assert.equal(
    canRetryUploadItem(arrivedAfterSwitch.nextItem, {
      disabled: false,
      canUploadVersion: true,
      currentFolderId: 'fld-B',
    }),
    false
  );
  assert.deepEqual(invalidateQueueOnFolderChange([entered.nextItem], 'fld-B'), []);
  assert.equal(invalidateQueueOnFolderChange([entered.nextItem], 'fld-A').length, 1);

  // fail policy + 409 FILE_CONFLICT stays error (never enters new_version conflict UI)
  const failConflict = transitionUploadFailureQueueItem(
    makeQueueItem({ conflictPolicy: 'fail' }),
    new ApiClientError(409, 'exists', 'FILE_CONFLICT'),
    { conflictPolicy: 'fail', canUploadVersion: true, currentFolderId: 'fld-A' }
  );
  assert.equal(failConflict.nextItem.status, 'error');
  assert.equal(failConflict.shouldSyncDelta, false);
  assert.match(failConflict.nextItem.errorMessage ?? '', /エラー通知/);
});

test('PR #47 PR 2/2 R3: executeGuardedUploadTask and isUploadSessionActive block demotion, A->B->A switch, unmount, and auth purge', async () => {
  // Base active session
  assert.equal(
    isUploadSessionActive({
      mounted: true,
      currentSessionGen: 1,
      expectedSessionGen: 1,
      currentFolderId: 'fld-A',
      originFolderId: 'fld-A',
      conflictPolicy: 'new_version',
      canUploadVersion: true,
    }),
    true
  );

  // R2-03: A -> B -> A (gen bumped 1 -> 2 -> 3) invalidates gen 1
  assert.equal(
    isUploadSessionActive({
      mounted: true,
      currentSessionGen: 3,
      expectedSessionGen: 1,
      currentFolderId: 'fld-A',
      originFolderId: 'fld-A',
      conflictPolicy: 'new_version',
      canUploadVersion: true,
    }),
    false
  );

  // Unmount blocks upload even if sessionGen matches
  assert.equal(
    isUploadSessionActive({
      mounted: false,
      currentSessionGen: 1,
      expectedSessionGen: 1,
      currentFolderId: 'fld-A',
      originFolderId: 'fld-A',
      conflictPolicy: 'fail',
      canUploadVersion: false,
    }),
    false
  );

  // Real guard runner blocks uploadWorkspaceFile when demoted right before start
  let uploadCalls = 0;
  let blockedReason = '';
  let optimisticStarted = false;
  let canUploadVersion = true;
  const blockedRes = await executeGuardedUploadTask({
    isActive: () =>
      isUploadSessionActive({
        mounted: true,
        currentSessionGen: 1,
        expectedSessionGen: 1,
        currentFolderId: 'fld-A',
        originFolderId: 'fld-A',
        conflictPolicy: 'new_version',
        canUploadVersion,
      }),
    onBlocked: (msg) => {
      blockedReason = msg;
    },
    onStartOptimistic: () => {
      optimisticStarted = true;
    },
    onFailOptimistic: () => {},
    runUpload: async () => {
      uploadCalls += 1;
      return { file: makeFileItem({ id: 'f', name: 'x' }), aiClassificationQueued: false };
    },
    onComplete: () => {},
    onFailure: () => {},
  });
  // Above ran while true -> completes once; now flip to false and verify 0 calls
  assert.equal(blockedRes, 'started_completed');
  assert.equal(uploadCalls, 1);

  canUploadVersion = false;
  uploadCalls = 0;
  optimisticStarted = false;
  const demotedRes = await executeGuardedUploadTask({
    isActive: () =>
      isUploadSessionActive({
        mounted: true,
        currentSessionGen: 2,
        expectedSessionGen: 1,
        currentFolderId: 'fld-A',
        originFolderId: 'fld-A',
        conflictPolicy: 'new_version',
        canUploadVersion,
      }),
    onBlocked: (msg) => {
      blockedReason = msg;
    },
    onStartOptimistic: () => {
      optimisticStarted = true;
    },
    onFailOptimistic: () => {},
    runUpload: async () => {
      uploadCalls += 1;
      return { file: makeFileItem({ id: 'f', name: 'x' }), aiClassificationQueued: false };
    },
    onComplete: () => {},
    onFailure: () => {},
  });
  assert.equal(demotedRes, 'blocked');
  assert.equal(uploadCalls, 0);
  assert.equal(optimisticStarted, false);
  assert.ok(blockedReason.length > 0);
});

test('R4-01: real useFileDropzoneUploader preserves originalTargetFileId across F1 -> deleted -> F2 and blocks reapply', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  const folderId = 'fld-r4-01';
  let uploadCalls = 0;
  let folderChildrenCalls = 0;
  let currentFiles: FileItem[] = [
    makeFileItem({
      id: 'F1',
      name: 'spec.pdf',
      current_version_num: 1,
      current_version_id: 'F1v1',
    }),
  ];

  const mockSyncStore = {
    getDirectoryView: () => ({
      files: currentFiles,
      existsInCache: true,
      nextCursor: null,
    }),
    startOptimisticUpload: () => undefined,
    failOrCancelOptimisticUpload: () => undefined,
    updateOptimisticUploadProgress: () => undefined,
    completeOptimisticUpload: () => undefined,
    syncDelta: async () => undefined,
  };

  await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
    {
      react: reactRuntime.react,
      '@/lib/sync-store': {
        getWorkspaceSyncStore: () => mockSyncStore,
      },
      '@/lib/files-api': {
        ApiClientError,
        MULTIPART_THRESHOLD_BYTES,
        registerAuthPurgeHook: () => () => undefined,
        listFileVersions: async () => ({ versions: [] }),
        listFolderChildren: async () => {
          folderChildrenCalls += 1;
          return {
            files: currentFiles,
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          };
        },
        uploadWorkspaceFile: async () => {
          uploadCalls += 1;
          if (uploadCalls === 1) {
            throw new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
              currentVersionId: 'F1v2',
            });
          }
          if (uploadCalls === 2) {
            throw new ApiClientError(400, 'required', 'EXPECTED_VERSION_REQUIRED');
          }
          throw new Error(`Unexpected extra uploadWorkspaceFile call #${uploadCalls}`);
        },
      },
    },
    path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.useFileDropzoneUploader({
            folderId,
            disabled: false,
            canUploadVersion: true,
          }),
        undefined,
        reactRuntime
      );

      harness.current.setConflictPolicy('new_version');
      await harness.flush();
      assert.equal(harness.current.conflictPolicy, 'new_version');

      const file = new File(['content-v1'], 'spec.pdf', { type: 'application/pdf' });
      harness.current.enqueueFiles([file]);
      await harness.flush();

      assert.equal(uploadCalls, 1);
      assert.equal(harness.current.queue.length, 1);
      let item = harness.current.queue[0]!;
      assert.equal(item.status, 'conflict');
      assert.equal(item.targetFileId, 'F1');
      assert.equal(item.originalTargetFileId, 'F1');

      // Step 2: F1 is deleted remotely -> inspect discovers fileNoLongerExists
      currentFiles = [];
      harness.current.handleInspectConflictLatest(item);
      await harness.flush();
      item = harness.current.queue[0]!;
      assert.equal(item.conflictInfo?.latestLoaded, true);
      assert.equal(item.conflictInfo?.fileNoLongerExists, true);

      // Step 3: Reapply as new file -> clears targetFileId but MUST keep originalTargetFileId === 'F1'
      harness.current.handleReapplyAfterConflict(item);
      await harness.flush();
      assert.equal(uploadCalls, 2);
      item = harness.current.queue[0]!;
      assert.equal(item.status, 'conflict');
      assert.equal(item.conflictInfo?.kind, 'version_required');
      assert.equal(item.targetFileId, undefined);
      assert.equal(item.originalTargetFileId, 'F1');

      // Step 4: F2 now occupies 'spec.pdf' -> inspect marks targetFileReplaced: true
      currentFiles = [
        makeFileItem({
          id: 'F2',
          name: 'spec.pdf',
          current_version_num: 1,
          current_version_id: 'F2v1',
        }),
      ];
      harness.current.handleInspectConflictLatest(item);
      await harness.flush();
      item = harness.current.queue[0]!;
      assert.equal(item.conflictInfo?.latestLoaded, true);
      assert.equal(item.conflictInfo?.latestFileId, 'F2');
      assert.equal(item.conflictInfo?.targetFileReplaced, true);
      assert.equal(item.originalTargetFileId, 'F1');
      assert.ok(folderChildrenCalls >= 2);

      // Step 5: Reapply MUST be refused (0 additional uploadWorkspaceFile calls)
      harness.current.handleReapplyAfterConflict(item);
      await harness.flush();
      assert.equal(uploadCalls, 2);

      harness.unmount();
    }
  );
});

test('R6-01: real useFileDropzoneUploader aborts all >50 active uploads and blocks late syncStore writes on auth purge and unmount', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const folderId = 'fld-r6-01';

  const runBatchScenario = async (trigger: 'auth_purge' | 'unmount') => {
    const reactRuntime = createMockReact();
    let purgeCallback: (() => void) | null = null;
    const signals: AbortSignal[] = [];
    const resolvers: Array<(value: { file: FileItem; aiClassificationQueued: boolean }) => void> = [];
    let completeOptimisticCalls = 0;

    const mockSyncStore = {
      getDirectoryView: () => ({
        files: [],
        existsInCache: true,
        nextCursor: null,
      }),
      startOptimisticUpload: () => undefined,
      failOrCancelOptimisticUpload: () => undefined,
      updateOptimisticUploadProgress: () => undefined,
      completeOptimisticUpload: () => {
        completeOptimisticCalls += 1;
      },
      syncDelta: async () => undefined,
    };

    await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
      {
        react: reactRuntime.react,
        '@/lib/sync-store': {
          getWorkspaceSyncStore: () => mockSyncStore,
        },
        '@/lib/files-api': {
          ApiClientError,
          MULTIPART_THRESHOLD_BYTES,
          registerAuthPurgeHook: (cb: () => void) => {
            purgeCallback = cb;
            return () => {
              if (purgeCallback === cb) purgeCallback = null;
            };
          },
          listFileVersions: async () => ({ versions: [] }),
          listFolderChildren: async () => ({
            files: [],
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          }),
          uploadWorkspaceFile: (opts: { signal?: AbortSignal }) => {
            if (opts.signal) signals.push(opts.signal);
            return new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
              (resolve) => {
                resolvers.push(resolve);
              }
            );
          },
        },
      },
      path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.useFileDropzoneUploader({
              folderId,
              disabled: false,
              canUploadVersion: true,
            }),
          undefined,
          reactRuntime
        );

        const files = Array.from(
          { length: 51 },
          (_, i) => new File([`body-${i}`], `file-${i}.txt`, { type: 'text/plain' })
        );
        harness.current.enqueueFiles(files);
        await harness.flush();

        // Active uploading rows are retained even past 50 items so conflicts never silently evict.
        assert.equal(harness.current.queue.length, 51);
        assert.equal(signals.length, 51);
        assert.equal(resolvers.length, 51);

        if (trigger === 'auth_purge') {
          assert.ok(purgeCallback !== null);
          purgeCallback();
          await harness.flush();
          assert.equal(harness.current.queue.length, 0);
        } else {
          harness.unmount();
        }

        // Every single one of the 51 in-flight signals must be aborted.
        const nonAborted = signals.filter((s) => !s.aborted).length;
        assert.equal(nonAborted, 0);

        // Even if all 51 server promises resolve late, 0 writes may reach WorkspaceSyncStore.
        resolvers.forEach((resolve, i) => {
          resolve({
            file: makeFileItem({ id: `late-${i}`, name: `file-${i}.txt` }),
            aiClassificationQueued: false,
          });
        });
        await harness.flush();
        assert.equal(completeOptimisticCalls, 0);

        if (trigger === 'auth_purge') {
          harness.unmount();
        }
      }
    );
  };

  await runBatchScenario('auth_purge');
  await runBatchScenario('unmount');
});

test('R7-02 & R7-03: stale retry/reapply blocked after auth purge, ensureFolderTree stops on abort, and cancel/unmount clear optimistic rows', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  // R7-02(b): ensureFolderTree stops creating child folder after abort while parent creation is pending
  let resolveParent!: (val: { folder: FolderSummary }) => void;
  const createdNames: string[] = [];
  const treeController = new AbortController();
  const treePromise = ensureFolderTree({
    rootFolderId: 'root',
    folderPaths: ['dir/sub'],
    signal: treeController.signal,
    createFolderFn: async (input) => {
      createdNames.push(input.name);
      if (input.name === 'dir') {
        return new Promise<{ folder: FolderSummary }>((res) => {
          resolveParent = res;
        });
      }
      throw new Error(`child folder ${input.name} must not be created after abort`);
    },
  });
  await new Promise<void>((res) => setImmediate(res));
  assert.deepEqual(createdNames, ['dir']);
  treeController.abort();
  resolveParent({ folder: makeFolderSummary('fld-dir', 'root', 'dir') });
  await assert.rejects(() => treePromise, (err: unknown) => {
    return err instanceof DOMException && err.name === 'AbortError';
  });
  assert.deepEqual(createdNames, ['dir']);

  // R7-02(a) & R7-03: stale handleRetry after auth purge does 0 uploads; cancel & unmount clear optimistic rows
  const reactRuntime = createMockReact();
  let purgeCallback: (() => void) | null = null;
  let uploadCalls = 0;
  const failOptimisticCalls: string[] = [];
  let resolveUpload!: (val: { file: FileItem; aiClassificationQueued: boolean }) => void;

  const mockSyncStore = {
    getDirectoryView: () => ({ files: [], existsInCache: true, nextCursor: null }),
    startOptimisticUpload: () => undefined,
    failOrCancelOptimisticUpload: (id: string) => {
      failOptimisticCalls.push(id);
    },
    updateOptimisticUploadProgress: () => undefined,
    completeOptimisticUpload: () => undefined,
    syncDelta: async () => undefined,
  };

  await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
    {
      react: reactRuntime.react,
      '@/lib/sync-store': {
        getWorkspaceSyncStore: () => mockSyncStore,
      },
      '@/lib/files-api': {
        ApiClientError,
        MULTIPART_THRESHOLD_BYTES,
        registerAuthPurgeHook: (cb: () => void) => {
          purgeCallback = cb;
          return () => {
            if (purgeCallback === cb) purgeCallback = null;
          };
        },
        listFileVersions: async () => ({ versions: [] }),
        listFolderChildren: async () => ({
          files: [],
          folders: [],
          breadcrumbs: [],
          nextCursor: null,
        }),
        uploadWorkspaceFile: () => {
          uploadCalls += 1;
          return new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
            (resolve) => {
              resolveUpload = resolve;
            }
          );
        },
      },
    },
    path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.useFileDropzoneUploader({
            folderId: 'fld-r7',
            disabled: false,
            canUploadVersion: true,
          }),
        undefined,
        reactRuntime
      );

      // Enqueue one upload, cancel it -> optimistic placeholder cleaned synchronously & status='cancelled'
      harness.current.enqueueFiles([new File(['a'], 'a.txt', { type: 'text/plain' })]);
      await harness.flush();
      assert.equal(uploadCalls, 1);
      const itemA = harness.current.queue[0]!;
      harness.current.handleCancel(itemA);
      await harness.flush();
      assert.equal(failOptimisticCalls.length, 1);
      assert.equal(harness.current.queue[0]?.status, 'cancelled');

      // Late resolve after cancel must NOT crash or revert cancelled status
      resolveUpload({
        file: makeFileItem({ id: 'f-a', name: 'a.txt' }),
        aiClassificationQueued: false,
      });
      await harness.flush();
      assert.equal(harness.current.queue[0]?.status, 'cancelled');

      // Capture stale handleRetry + cancelled item, run auth purge, invoke -> 0 new uploads
      const staleRetry = harness.current.handleRetry;
      const staleItem = harness.current.queue[0]!;
      assert.ok(purgeCallback !== null);
      purgeCallback();
      await harness.flush();
      staleRetry(staleItem);
      await harness.flush();
      assert.equal(uploadCalls, 1);

      // Start new upload after purge, then unmount -> optimistic placeholder cleaned synchronously
      harness.current.enqueueFiles([new File(['b'], 'b.txt', { type: 'text/plain' })]);
      await harness.flush();
      assert.equal(uploadCalls, 2);
      const beforeUnmount = failOptimisticCalls.length;
      harness.unmount();
      assert.equal(failOptimisticCalls.length, beforeUnmount + 1);
    }
  );
});

test('R8-03: cancel -> immediate retry isolates optimistic IDs so late abort/success of attempt 1 cannot corrupt attempt 2', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  const startedIds: string[] = [];
  const failedIds: string[] = [];
  const completedIds: string[] = [];
  const deferreds: Array<{
    resolve: (v: { file: FileItem; aiClassificationQueued: boolean }) => void;
    reject: (e: unknown) => void;
  }> = [];

  const mockSyncStore = {
    getDirectoryView: () => ({ files: [], existsInCache: true, nextCursor: null }),
    startOptimisticUpload: (_folderId: string, optId: string) => {
      startedIds.push(optId);
    },
    failOrCancelOptimisticUpload: (optId: string) => {
      failedIds.push(optId);
    },
    updateOptimisticUploadProgress: () => undefined,
    completeOptimisticUpload: (optId: string) => {
      completedIds.push(optId);
    },
    syncDelta: async () => undefined,
  };

  await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
    {
      react: reactRuntime.react,
      '@/lib/sync-store': {
        getWorkspaceSyncStore: () => mockSyncStore,
      },
      '@/lib/files-api': {
        ApiClientError,
        MULTIPART_THRESHOLD_BYTES,
        registerAuthPurgeHook: () => () => undefined,
        listFileVersions: async () => ({ versions: [] }),
        listFolderChildren: async () => ({
          files: [],
          folders: [],
          breadcrumbs: [],
          nextCursor: null,
        }),
        uploadWorkspaceFile: () =>
          new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
            (resolve, reject) => {
              deferreds.push({ resolve, reject });
            }
          ),
      },
    },
    path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.useFileDropzoneUploader({
            folderId: 'fld-r8-03',
            disabled: false,
            canUploadVersion: true,
          }),
        undefined,
        reactRuntime
      );

      harness.current.enqueueFiles([new File(['data'], 'report.bin', { type: 'application/octet-stream' })]);
      await harness.flush();
      assert.equal(deferreds.length, 1);
      assert.equal(startedIds.length, 1);

      // Cancel attempt 1, then immediately retry (attempt 2)
      harness.current.handleCancel(harness.current.queue[0]!);
      await harness.flush();
      harness.current.handleRetry(harness.current.queue[0]!);
      await harness.flush();

      assert.equal(deferreds.length, 2);
      assert.equal(startedIds.length, 2);
      assert.notEqual(startedIds[0], startedIds[1]);
      assert.deepEqual(failedIds, [startedIds[0]]);

      // Late AbortError from attempt 1 must NOT overwrite attempt 2's uploading state or optimistic row
      deferreds[0]!.reject(new DOMException('aborted', 'AbortError'));
      await harness.flush();
      assert.equal(harness.current.queue[0]?.status, 'uploading');
      assert.deepEqual(failedIds, [startedIds[0]]);
      assert.deepEqual(completedIds, []);

      // Unmount cleans up attempt 2's optimistic row exactly once
      harness.unmount();
      assert.deepEqual(failedIds, [startedIds[0], startedIds[1]]);
    }
  );
});

test('R9-02: aborting base-version lookup -> immediate retry -> late AbortError cannot cancel attempt 2', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  const versionDeferreds: Array<{
    resolve: (v: FileVersionListResponse) => void;
    reject: (e: unknown) => void;
  }> = [];
  let uploadCalls = 0;

  const mockSyncStore = {
    getDirectoryView: () => ({
      files: [
        makeFileItem({
          id: 'f-no-ver-id',
          name: 'doc.pdf',
          current_version_num: 1,
        }),
      ],
      existsInCache: true,
      nextCursor: null,
    }),
    startOptimisticUpload: () => undefined,
    failOrCancelOptimisticUpload: () => undefined,
    updateOptimisticUploadProgress: () => undefined,
    completeOptimisticUpload: () => undefined,
    syncDelta: async () => undefined,
  };

  await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
    {
      react: reactRuntime.react,
      '@/lib/sync-store': {
        getWorkspaceSyncStore: () => mockSyncStore,
      },
      '@/lib/files-api': {
        ApiClientError,
        MULTIPART_THRESHOLD_BYTES,
        registerAuthPurgeHook: () => () => undefined,
        listFileVersions: () =>
          new Promise<FileVersionListResponse>((resolve, reject) => {
            versionDeferreds.push({ resolve, reject });
          }),
        listFolderChildren: async () => ({
          files: [],
          folders: [],
          breadcrumbs: [],
          nextCursor: null,
        }),
        uploadWorkspaceFile: () => {
          uploadCalls += 1;
          return new Promise(() => undefined);
        },
      },
    },
    path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.useFileDropzoneUploader({
            folderId: 'fld-r9-02',
            disabled: false,
            canUploadVersion: true,
          }),
        undefined,
        reactRuntime
      );

      harness.current.setConflictPolicy('new_version');
      await harness.flush();
      harness.current.enqueueFiles([new File(['pdf'], 'doc.pdf', { type: 'application/pdf' })]);
      await harness.flush();
      assert.equal(versionDeferreds.length, 1);

      // Cancel during base-version lookup, then immediately retry
      harness.current.handleCancel(harness.current.queue[0]!);
      await harness.flush();
      harness.current.handleRetry(harness.current.queue[0]!);
      await harness.flush();
      assert.equal(versionDeferreds.length, 2);

      // Attempt 2 resolves version lookup and starts uploading
      versionDeferreds[1]!.resolve({
        versions: [
          {
            id: 'ver-1',
            versionNum: 1,
            sizeBytes: 3,
            mimeType: 'application/pdf',
            uploadedBy: 'u1',
            uploadedByName: 'User 1',
            createdAt: '2026-12-28T00:00:00.000Z',
            uploadStatus: 'completed',
            isCurrent: true,
          },
        ],
        nextCursor: null,
        hasMore: false,
      });
      await harness.flush();
      assert.equal(uploadCalls, 1);
      assert.equal(harness.current.queue[0]?.status, 'uploading');

      // Late AbortError from attempt 1 must NOT overwrite attempt 2's uploading state
      versionDeferreds[0]!.reject(new DOMException('aborted', 'AbortError'));
      await harness.flush();
      assert.equal(harness.current.queue[0]?.status, 'uploading');

      harness.unmount();
    }
  );
});

test('R10-03: 51-file upload keeps the conflicted row visible and inspectable after 50 other files succeed', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );
  const reactRuntime = createMockReact();
  const deferreds: Array<{
    name: string;
    resolve: (v: { file: FileItem; aiClassificationQueued: boolean }) => void;
    reject: (e: unknown) => void;
  }> = [];
  let inspectCalls = 0;

  const mockSyncStore = {
    getDirectoryView: () => ({
      files: [
        makeFileItem({
          id: 'existing-0',
          name: 'file-0.txt',
          current_version_num: 1,
          current_version_id: 'ver-0-1',
        }),
      ],
      existsInCache: true,
      nextCursor: null,
    }),
    startOptimisticUpload: () => undefined,
    failOrCancelOptimisticUpload: () => undefined,
    updateOptimisticUploadProgress: () => undefined,
    completeOptimisticUpload: () => undefined,
    syncDelta: async () => undefined,
  };

  await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
    {
      react: reactRuntime.react,
      '@/lib/sync-store': {
        getWorkspaceSyncStore: () => mockSyncStore,
      },
      '@/lib/files-api': {
        ApiClientError,
        MULTIPART_THRESHOLD_BYTES,
        registerAuthPurgeHook: () => () => undefined,
        listFileVersions: async () => ({ versions: [], nextCursor: null, hasMore: false }),
        listFolderChildren: async () => {
          inspectCalls += 1;
          return {
            files: [
              makeFileItem({
                id: 'existing-0',
                name: 'file-0.txt',
                current_version_num: 2,
                current_version_id: 'ver-0-2',
              }),
            ],
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          };
        },
        uploadWorkspaceFile: (opts: { file: File }) =>
          new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
            (resolve, reject) => {
              deferreds.push({ name: opts.file.name, resolve, reject });
            }
          ),
      },
    },
    path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
    async (mod) => {
      const harness = mountHook(
        () =>
          mod.useFileDropzoneUploader({
            folderId: 'fld-r10-03',
            disabled: false,
            canUploadVersion: true,
          }),
        undefined,
        reactRuntime
      );

      harness.current.setConflictPolicy('new_version');
      await harness.flush();

      const files = Array.from(
        { length: 51 },
        (_, i) => new File([`body-${i}`], `file-${i}.txt`, { type: 'text/plain' })
      );
      harness.current.enqueueFiles(files);
      await harness.flush();
      assert.equal(deferreds.length, 51);

      // File #0 hits 409 BASE_VERSION_CONFLICT; files #1..#50 succeed
      for (const entry of deferreds) {
        if (entry.name === 'file-0.txt') {
          entry.reject(
            new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
              currentVersionId: 'ver-0-2',
            })
          );
        } else {
          entry.resolve({
            file: makeFileItem({ id: `ok-${entry.name}`, name: entry.name }),
            aiClassificationQueued: false,
          });
        }
      }
      await harness.flush();

      assert.equal(harness.current.queue.length, 50);
      const conflictRow = harness.current.queue.find((q) => q.fileName === 'file-0.txt');
      assert.ok(conflictRow !== undefined);
      assert.equal(conflictRow.status, 'conflict');

      harness.current.handleInspectConflictLatest(conflictRow);
      await harness.flush();
      assert.equal(inspectCalls, 1);
      const reloadedRow = harness.current.queue.find((q) => q.fileName === 'file-0.txt');
      assert.equal(reloadedRow?.conflictInfo?.latestLoaded, true);
      assert.equal(reloadedRow?.conflictInfo?.latestVersionNum, 2);

      harness.unmount();
    }
  );

  // R11-03: Demoting 51 conflicted items trims terminal error history down to 50
  const conflictedBatch: UploadQueueItem[] = Array.from({ length: 51 }, (_, i) => ({
    localId: `c-${i}`,
    originFolderId: 'fld-1',
    fileName: `f-${i}.txt`,
    folderResolved: true,
    conflictPolicy: 'new_version',
    baseLookupState: 'resolved',
    file: new File(['x'], `f-${i}.txt`),
    targetFolderId: 'fld-1',
    sizeBytes: 1,
    mode: 'single',
    status: 'conflict',
    percent: 0,
    controller: new AbortController(),
  }));
  const demoted = invalidateQueueOnDemotion(conflictedBatch);
  assert.equal(demoted.length, 50);
  assert.equal(demoted.every((item) => item.status === 'error'), true);
});

test('R15-03: synchronous double-call on handleReapplyAfterConflict and handleRetry starts only 1 upload with no dangling optimistic rows', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  const runScenario = async (mode: 'reapply' | 'retry') => {
    const reactRuntime = createMockReact();
    const activeOptimistic = new Set<string>();
    const uploadDeferreds: Array<{
      resolve: (v: { file: FileItem; aiClassificationQueued: boolean }) => void;
      reject: (e: unknown) => void;
    }> = [];

    const mockSyncStore = {
      getDirectoryView: () => ({
        files: [
          makeFileItem({
            id: 'f-1',
            name: 'doc.txt',
            current_version_num: 1,
            current_version_id: 'ver-1',
          }),
        ],
        existsInCache: true,
        nextCursor: null,
      }),
      startOptimisticUpload: (_folderId: string, optId: string) => {
        activeOptimistic.add(optId);
      },
      failOrCancelOptimisticUpload: (optId: string) => {
        activeOptimistic.delete(optId);
      },
      updateOptimisticUploadProgress: () => undefined,
      completeOptimisticUpload: (optId: string) => {
        activeOptimistic.delete(optId);
      },
      syncDelta: async () => undefined,
    };

    await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
      {
        react: reactRuntime.react,
        '@/lib/sync-store': {
          getWorkspaceSyncStore: () => mockSyncStore,
        },
        '@/lib/files-api': {
          ApiClientError,
          MULTIPART_THRESHOLD_BYTES,
          registerAuthPurgeHook: () => () => undefined,
          listFileVersions: async () => ({ versions: [], nextCursor: null, hasMore: false }),
          listFolderChildren: async () => ({
            files: [
              makeFileItem({
                id: 'f-1',
                name: 'doc.txt',
                current_version_num: 2,
                current_version_id: 'ver-2',
              }),
            ],
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          }),
          uploadWorkspaceFile: () =>
            new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
              (resolve, reject) => {
                uploadDeferreds.push({ resolve, reject });
              }
            ),
        },
      },
      path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
      async (mod) => {
        const harness = mountHook(
          () =>
            mod.useFileDropzoneUploader({
              folderId: 'fld-r15-03',
              disabled: false,
              canUploadVersion: true,
            }),
          undefined,
          reactRuntime
        );
        harness.current.setConflictPolicy('new_version');
        await harness.flush();

        harness.current.enqueueFiles([new File(['abc'], 'doc.txt', { type: 'text/plain' })]);
        await harness.flush();
        assert.equal(uploadDeferreds.length, 1);

        if (mode === 'reapply') {
          uploadDeferreds[0]!.reject(
            new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
              currentVersionId: 'ver-2',
            })
          );
          await harness.flush();
          const conflictItem = harness.current.queue[0]!;
          assert.equal(conflictItem.status, 'conflict');
          harness.current.handleInspectConflictLatest(conflictItem);
          await harness.flush();
          const loadedItem = harness.current.queue[0]!;
          assert.equal(loadedItem.conflictInfo?.latestLoaded, true);

          // Synchronous double-call before re-render
          harness.current.handleReapplyAfterConflict(loadedItem);
          harness.current.handleReapplyAfterConflict(loadedItem);
        } else {
          uploadDeferreds[0]!.reject(new Error('network fail'));
          await harness.flush();
          const errItem = harness.current.queue[0]!;
          assert.equal(errItem.status, 'error');

          // Synchronous double-call before re-render
          harness.current.handleRetry(errItem);
          harness.current.handleRetry(errItem);
        }
        await harness.flush();

        assert.equal(uploadDeferreds.length, 2);
        uploadDeferreds[1]!.resolve({
          file: makeFileItem({ id: 'f-1', name: 'doc.txt', current_version_num: 3 }),
          aiClassificationQueued: false,
        });
        await harness.flush();
        assert.equal(activeOptimistic.size, 0);
        assert.equal(harness.current.queue[0]?.status, 'done');
        harness.unmount();
      }
    );
  };

  await runScenario('reapply');
  await runScenario('retry');
});

test('R16-03: demoting canUploadVersion aborts active new_version uploads and blocks late success even after re-grant', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  const runCase = async (mode: 'reapply' | 'retry', regrantBeforeResolve: boolean) => {
    const reactRuntime = createMockReact();
    const activeOptimistic = new Set<string>();
    let completeCalls = 0;
    let onUploadedCalls = 0;
    const uploads: Array<{
      signal?: AbortSignal;
      resolve: (v: { file: FileItem; aiClassificationQueued: boolean }) => void;
      reject: (e: unknown) => void;
    }> = [];

    const mockSyncStore = {
      getDirectoryView: () => ({
        files: [
          makeFileItem({
            id: 'f-1',
            name: 'doc.txt',
            current_version_num: 1,
            current_version_id: 'ver-1',
          }),
        ],
        existsInCache: true,
        nextCursor: null,
      }),
      startOptimisticUpload: (_folderId: string, optId: string) => {
        activeOptimistic.add(optId);
      },
      failOrCancelOptimisticUpload: (optId: string) => {
        activeOptimistic.delete(optId);
      },
      updateOptimisticUploadProgress: () => undefined,
      completeOptimisticUpload: (optId: string) => {
        completeCalls += 1;
        activeOptimistic.delete(optId);
      },
      syncDelta: async () => undefined,
    };

    await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
      {
        react: reactRuntime.react,
        '@/lib/sync-store': {
          getWorkspaceSyncStore: () => mockSyncStore,
        },
        '@/lib/files-api': {
          ApiClientError,
          MULTIPART_THRESHOLD_BYTES,
          registerAuthPurgeHook: () => () => undefined,
          listFileVersions: async () => ({ versions: [], nextCursor: null, hasMore: false }),
          listFolderChildren: async () => ({
            files: [
              makeFileItem({
                id: 'f-1',
                name: 'doc.txt',
                current_version_num: 2,
                current_version_id: 'ver-2',
              }),
            ],
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          }),
          uploadWorkspaceFile: (opts: { signal?: AbortSignal }) =>
            new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
              (resolve, reject) => {
                uploads.push({ signal: opts.signal, resolve, reject });
              }
            ),
        },
      },
      path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
      async (mod) => {
        const harness = mountHook(
          (props: { canUploadVersion: boolean }) =>
            mod.useFileDropzoneUploader({
              folderId: 'fld-r16-03',
              disabled: false,
              canUploadVersion: props.canUploadVersion,
              onUploaded: () => {
                onUploadedCalls += 1;
              },
            }),
          { canUploadVersion: true },
          reactRuntime
        );
        harness.current.setConflictPolicy('new_version');
        await harness.flush();

        harness.current.enqueueFiles([new File(['abc'], 'doc.txt', { type: 'text/plain' })]);
        await harness.flush();
        assert.equal(uploads.length, 1);

        if (mode === 'reapply') {
          uploads[0]!.reject(
            new ApiClientError(409, 'conflict', 'BASE_VERSION_CONFLICT', {
              currentVersionId: 'ver-2',
            })
          );
          await harness.flush();
          harness.current.handleInspectConflictLatest(harness.current.queue[0]!);
          await harness.flush();
          harness.current.handleReapplyAfterConflict(harness.current.queue[0]!);
        } else {
          uploads[0]!.reject(new Error('transient'));
          await harness.flush();
          harness.current.handleRetry(harness.current.queue[0]!);
        }
        await harness.flush();
        assert.equal(uploads.length, 2);
        assert.equal(activeOptimistic.size, 1);

        // Demote canUploadVersion -> abort active new_version upload, clear optimistic row, mark error
        harness.render({ canUploadVersion: false });
        await harness.flush();
        assert.equal(uploads[1]!.signal?.aborted, true);
        assert.equal(activeOptimistic.size, 0);
        assert.equal(harness.current.queue[0]?.status, 'error');

        if (regrantBeforeResolve) {
          harness.render({ canUploadVersion: true });
          await harness.flush();
        }

        // Late HTTP 200 from aborted old-session upload MUST NOT mutate cache or fire onUploaded
        uploads[1]!.resolve({
          file: makeFileItem({ id: 'f-1', name: 'doc.txt', current_version_num: 3 }),
          aiClassificationQueued: false,
        });
        await harness.flush();

        assert.equal(completeCalls, 0);
        assert.equal(onUploadedCalls, 0);
        assert.equal(activeOptimistic.size, 0);
        assert.equal(harness.current.queue[0]?.status, 'error');
        harness.unmount();
      }
    );
  };

  await runCase('reapply', false);
  await runCase('retry', false);
  await runCase('reapply', true);
  await runCase('retry', true);
});

test('R17-03: demoting canUploadVersion does NOT abort or hang conflictPolicy=fail uploads', async () => {
  const { createMockReact, mountHook, withModuleMocks } = await import(
    './helpers/react-hook-harness'
  );

  const runFailPolicyCase = async (outcome: 'success' | 'error') => {
    const reactRuntime = createMockReact();
    const activeOptimistic = new Set<string>();
    let completeCalls = 0;
    let onUploadedCalls = 0;
    let uploadSignal: AbortSignal | undefined;
    let resolveUpload!: (v: { file: FileItem; aiClassificationQueued: boolean }) => void;
    let rejectUpload!: (e: unknown) => void;

    const mockSyncStore = {
      getDirectoryView: () => ({
        files: [],
        existsInCache: true,
        nextCursor: null,
      }),
      startOptimisticUpload: (_folderId: string, optId: string) => {
        activeOptimistic.add(optId);
      },
      failOrCancelOptimisticUpload: (optId: string) => {
        activeOptimistic.delete(optId);
      },
      updateOptimisticUploadProgress: () => undefined,
      completeOptimisticUpload: (optId: string) => {
        completeCalls += 1;
        activeOptimistic.delete(optId);
      },
      syncDelta: async () => undefined,
    };

    await withModuleMocks<typeof import('@/lib/use-file-dropzone-uploader')>(
      {
        react: reactRuntime.react,
        '@/lib/sync-store': {
          getWorkspaceSyncStore: () => mockSyncStore,
        },
        '@/lib/files-api': {
          ApiClientError,
          MULTIPART_THRESHOLD_BYTES,
          registerAuthPurgeHook: () => () => undefined,
          listFileVersions: async () => ({ versions: [], nextCursor: null, hasMore: false }),
          listFolderChildren: async () => ({
            files: [],
            folders: [],
            breadcrumbs: [],
            nextCursor: null,
          }),
          uploadWorkspaceFile: (opts: { signal?: AbortSignal }) => {
            uploadSignal = opts.signal;
            return new Promise<{ file: FileItem; aiClassificationQueued: boolean }>(
              (resolve, reject) => {
                resolveUpload = resolve;
                rejectUpload = reject;
              }
            );
          },
        },
      },
      path.resolve(__dirname, '../src/lib/use-file-dropzone-uploader.js'),
      async (mod) => {
        const harness = mountHook(
          (props: { canUploadVersion: boolean }) =>
            mod.useFileDropzoneUploader({
              folderId: 'fld-r17-03',
              disabled: false,
              canUploadVersion: props.canUploadVersion,
              onUploaded: () => {
                onUploadedCalls += 1;
              },
            }),
          { canUploadVersion: true },
          reactRuntime
        );
        // Default conflictPolicy is 'fail'
        assert.equal(harness.current.conflictPolicy, 'fail');
        harness.current.enqueueFiles([new File(['hello'], 'new.txt', { type: 'text/plain' })]);
        await harness.flush();
        assert.equal(activeOptimistic.size, 1);

        // Demote overwrite permission while keeping create-upload permission
        harness.render({ canUploadVersion: false });
        await harness.flush();
        assert.equal(uploadSignal?.aborted, false);
        assert.equal(harness.current.queue[0]?.status, 'uploading');

        if (outcome === 'success') {
          resolveUpload({
            file: makeFileItem({ id: 'f-new', name: 'new.txt', current_version_num: 1 }),
            aiClassificationQueued: false,
          });
          await harness.flush();
          assert.equal(completeCalls, 1);
          assert.equal(onUploadedCalls, 1);
          assert.equal(activeOptimistic.size, 0);
          assert.equal(harness.current.queue[0]?.status, 'done');
        } else {
          rejectUpload(new ApiClientError(500, 'server error', 'INTERNAL_ERROR'));
          await harness.flush();
          assert.equal(completeCalls, 0);
          assert.equal(onUploadedCalls, 0);
          assert.equal(activeOptimistic.size, 0);
          assert.equal(harness.current.queue[0]?.status, 'error');
        }
        harness.unmount();
      }
    );
  };

  await runFailPolicyCase('success');
  await runFailPolicyCase('error');
});
