import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createOltpObjectStoresFromEnv,
  createS3ObjectStore,
  signS3Request,
} from '../../src/repositories/s3-object-store.js';
import {
  StorageIoInsideTransactionError,
  withTenantTransaction,
} from '../../src/db/connection.js';
import {
  createFsNoteAttachmentStore,
  ObjectStorePreconditionError,
} from '../../src/repositories/sync-object-store.js';
import {
  startSigV4S3TestServer,
  type S3TestServerHandle,
} from '../helpers/s3-test-server.js';

describe('Node S3/R2 SigV4 object store adapter', () => {
  let server: S3TestServerHandle | null = null;

  afterEach(async () => {
    if (server) {
      await server.close();
      server = null;
    }
  });

  it('matches official AWS S3 SigV4 GET Object test vector', () => {
    const signed = signS3Request({
      method: 'GET',
      canonicalUri: '/test.txt',
      hostHeader: 'examplebucket.s3.amazonaws.com',
      range: 'bytes=0-9',
      region: 'us-east-1',
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      payloadSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      now: new Date('2013-05-24T00:00:00Z'),
    });

    expect(signed['x-amz-date']).toBe('20130524T000000Z');
    expect(signed.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41'
    );
  });

  it('supports PUT/GET/HEAD/Range/416/404, paginated chunk cleanup, note attachments, and redirect rejection', async () => {
    server = await startSigV4S3TestServer({
      accessKeyId: 's3-ak',
      secretAccessKey: 's3-sk',
      region: 'us-east-1',
      bucket: 'files-unit',
      listPageSize: 2,
    });

    const bundle = createS3ObjectStore({
      endpoint: server.endpoint,
      bucket: server.bucket,
      region: 'us-east-1',
      accessKeyId: 's3-ak',
      secretAccessKey: 's3-sk',
      forcePathStyle: true,
    });

    // 1. Sync object PUT + Range GET (206), zero-length HEAD, EOF 416, past-EOF null
    const payload = Buffer.from('0123456789abcdefghijklmnopqrstuvwxyz', 'utf8');
    await bundle.syncObjectStore.putObject('tenants/t1/files/doc.txt', payload);

    const midSlice = await bundle.syncObjectStore.getObjectSlice('tenants/t1/files/doc.txt', 10, 6);
    expect(Buffer.from(midSlice!).toString('utf8')).toBe('abcdef');

    const meta = await bundle.headObject('tenants/t1/files/doc.txt');
    expect(meta?.etag).toBeTruthy();
    const boundSlice = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      10,
      6,
      { ifMatchEtag: meta!.etag }
    );
    expect(Buffer.from(boundSlice!).toString('utf8')).toBe('abcdef');

    await expect(
      bundle.syncObjectStore.getObjectSlice('tenants/t1/files/doc.txt', 10, 6, {
        ifMatchEtag: '"stale-etag"',
      })
    ).rejects.toBeInstanceOf(ObjectStorePreconditionError);

    const zeroAtEnd = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      payload.length,
      0
    );
    expect(zeroAtEnd).toEqual(new Uint8Array(0));

    const pastEndZero = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      payload.length + 1,
      0
    );
    expect(pastEndZero).toBeNull();

    const exactEof416 = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      payload.length,
      10
    );
    expect(exactEof416).toEqual(new Uint8Array(0));

    // HTTP 416 omits ETag on GET response; conditional HEAD must verify ifMatchEtag cleanly
    const exactEof416Bound = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      payload.length,
      10,
      { ifMatchEtag: meta!.etag }
    );
    expect(exactEof416Bound).toEqual(new Uint8Array(0));

    await expect(
      bundle.syncObjectStore.getObjectSlice('tenants/t1/files/doc.txt', payload.length, 10, {
        ifMatchEtag: '"stale-etag"',
      })
    ).rejects.toBeInstanceOf(ObjectStorePreconditionError);

    const beyondEof416 = await bundle.syncObjectStore.getObjectSlice(
      'tenants/t1/files/doc.txt',
      payload.length + 5,
      10
    );
    expect(beyondEof416).toBeNull();

    expect(await bundle.syncObjectStore.getObjectSlice('tenants/t1/missing.txt', 0, 10)).toBeNull();

    // 2. Chunk staging + paginated ListObjectsV2 cleanup (5 chunks, pageSize=2 -> 3 pages)
    for (let i = 0; i < 5; i += 1) {
      await bundle.syncObjectStore.putChunk('sess-abc', i, Buffer.from(`chunk-${i}`));
    }
    const c2 = await bundle.syncObjectStore.getChunk('_chunks/sess-abc/2.part');
    expect(Buffer.from(c2!).toString('utf8')).toBe('chunk-2');

    await bundle.syncObjectStore.deleteSessionChunks('sess-abc');
    const remainingChunks = await bundle.listKeysByPrefix('_chunks/sess-abc/');
    expect(remainingChunks).toEqual([]);

    // 3. Note attachment preserves MIME type
    await bundle.noteAttachmentStore.putObject(
      'tenants/t1/note-attachments/n1/a1',
      Buffer.from([0x89, 0x50, 0x4e, 0x47]),
      'image/png'
    );
    const att = await bundle.noteAttachmentStore.getObject('tenants/t1/note-attachments/n1/a1');
    expect(att?.mimeType).toBe('image/png');
    expect(Buffer.from(att!.bytes)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47]));

    // 4. Redirect rejected fail-closed
    await expect(
      bundle.syncObjectStore.getObjectSlice('__test_redirect__', 0, 10)
    ).rejects.toThrow(/redirect/i);

    // 5. Idempotent delete
    await bundle.syncObjectStore.deleteObject('tenants/t1/files/doc.txt');
    await bundle.syncObjectStore.deleteObject('tenants/t1/files/doc.txt');
    expect(await bundle.headObject('tenants/t1/files/doc.txt')).toBeNull();
  });

  it('serves partial getObjectSlice when storage returns HTTP 200 full body and cancels remainder', async () => {
    let streamCancelled = false;
    const bundle = createS3ObjectStore({
      endpoint: 'http://127.0.0.1:19000',
      bucket: 'files-unit',
      region: 'us-east-1',
      accessKeyId: 'ak',
      secretAccessKey: 'sk',
      forcePathStyle: true,
      fetchFn: (async () => {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(Buffer.from('01234', 'utf8'));
            controller.enqueue(Buffer.from('56789', 'utf8'));
            controller.close();
          },
          cancel() {
            streamCancelled = true;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'content-length': '10', 'content-type': 'application/octet-stream' },
        });
      }) as typeof fetch,
    });

    const slice = await bundle.syncObjectStore.getObjectSlice('tenants/t1/files/full.txt', 2, 3);
    expect(slice).not.toBeNull();
    expect(Buffer.from(slice!).toString('utf8')).toBe('234');
    expect(streamCancelled).toBe(true);
  });

  it('rejects insecure non-loopback HTTP, mixed FS+S3, partial S3, and unknown backend envs', () => {
    expect(() =>
      createS3ObjectStore({
        endpoint: 'http://s3.example.com',
        bucket: 'files-bucket',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
      })
    ).toThrow(/insecure non-loopback/i);

    expect(() =>
      createOltpObjectStoresFromEnv({
        OLTP_OBJECT_STORE_BACKEND: 'gcs',
      })
    ).toThrow(/unsupported/i);

    expect(() =>
      createOltpObjectStoresFromEnv({
        SYNC_OBJECT_STORE_DIR: '/tmp/store',
        S3_BUCKET: 'files-bucket',
      })
    ).toThrow(/both/i);

    expect(() =>
      createOltpObjectStoresFromEnv({
        S3_ENDPOINT: 'https://account.r2.cloudflarestorage.com',
      })
    ).toThrow(/partial/i);

    expect(createOltpObjectStoresFromEnv({})).toBeUndefined();

    const ok = createOltpObjectStoresFromEnv({
      OLTP_OBJECT_STORE_BACKEND: 's3',
      S3_ENDPOINT: 'https://account.r2.cloudflarestorage.com',
      S3_BUCKET: 'files-r2',
      S3_ACCESS_KEY_ID: 'ak-r2',
      S3_SECRET_ACCESS_KEY: 'sk-r2',
    });
    expect(ok?.backend).toBe('s3');
    expect(ok?.noteAttachmentStore).toBeDefined();
  });

  it('supports filesystem NoteAttachmentStore put/get/delete with path-traversal guards', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'files-fs-note-att-'));
    try {
      const resolved = createOltpObjectStoresFromEnv({
        OLTP_OBJECT_STORE_BACKEND: 'fs',
        SYNC_OBJECT_STORE_DIR: tmpDir,
      });
      expect(resolved?.backend).toBe('fs');
      expect(resolved?.noteAttachmentStore).toBeDefined();

      const store = createFsNoteAttachmentStore(path.join(tmpDir, 'note-attachments'));
      const key = 'tenant-1/note-1/att-1.png';
      const bytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

      await store.putObject(key, bytes, 'image/png');
      const loaded = await store.getObject(key);
      expect(loaded).not.toBeNull();
      expect(loaded?.mimeType).toBe('image/png');
      expect(Array.from(loaded?.bytes ?? [])).toEqual(Array.from(bytes));

      await expect(store.putObject('../escape.png', bytes, 'image/png')).rejects.toThrow();
      await expect(store.getObject('../escape.png')).rejects.toThrow();

      await store.deleteObject?.(key);
      expect(await store.getObject(key)).toBeNull();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects S3 getObjectSlice (zero-byte, range, and 416 EOF) and headObject inside TX (Issue #44 PR 2/2)', async () => {
    const bundle = createS3ObjectStore({
      endpoint: 'http://127.0.0.1:19000',
      bucket: 'files-unit',
      region: 'us-east-1',
      accessKeyId: 'ak',
      secretAccessKey: 'sk',
      forcePathStyle: true,
      fetchFn: (async (_url, init) => {
        const method = init?.method ?? 'GET';
        if (method === 'HEAD') {
          return new Response(null, {
            status: 200,
            headers: {
              'content-length': '5',
              'content-type': 'application/octet-stream',
              etag: '"etag-eof"',
            },
          });
        }
        return new Response(null, { status: 416 });
      }) as typeof fetch,
    });

    const fakeDb = {
      transaction() {
        return {
          setIsolationLevel() {
            return this;
          },
          async execute<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
            return fn({
              async executeQuery() {
                return { rows: [] };
              },
            });
          },
        };
      },
    } as unknown as Parameters<typeof withTenantTransaction>[0];

    await withTenantTransaction(fakeDb, 'tenant-s3', async () => {
      await expect(
        bundle.syncObjectStore.getObjectSlice('tenants/t1/files/f.txt', 0, 0, {
          ifMatchEtag: '"etag-eof"',
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);

      await expect(
        bundle.syncObjectStore.getObjectSlice('tenants/t1/files/f.txt', 5, 10, {
          ifMatchEtag: '"etag-eof"',
        })
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);

      await expect(
        bundle.syncObjectStore.getObjectSlice('tenants/t1/files/f.txt', 0, 4)
      ).rejects.toBeInstanceOf(StorageIoInsideTransactionError);

      await expect(bundle.headObject('tenants/t1/files/f.txt')).rejects.toBeInstanceOf(
        StorageIoInsideTransactionError
      );
    });
  });
});
