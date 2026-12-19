import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  ContentInspectorIntegrityError,
  ContentInspectorObjectNotFoundError,
  createContentEngineSyncInspector,
  createSyncContentInspectorFromEnv,
} from '../../src/repositories/sync-content-inspector.js';

const TOKEN = 'test-content-engine-token-32-chars-ok';

function sha256Hex(s: string): string {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

describe('ContentEngineSyncInspector objectKey extraction mode', () => {
  it('sends objectKey without payloadBase64 for extractor-supported MIME types and verifies inputSha256', async () => {
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const expectedPdfSha = sha256Hex('synthetic-pdf');
    const excerpt = 'Clean quarterly board report';

    const inspector = createContentEngineSyncInspector({
      baseUrl: 'http://127.0.0.1:8790',
      internalToken: TOKEN,
      useObjectKey: true,
      fetchFn: (async (url: string | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        calls.push({ url: String(url), body });
        if (String(url).endsWith('/v1/extract')) {
          return new Response(
            JSON.stringify({
              schemaVersion: 1,
              operationId: body.operationId,
              extractor: 'pdf',
              charCount: excerpt.length,
              truncated: false,
              inputSha256: expectedPdfSha,
              excerpt,
            }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json',
                'x-object-etag': '"etag-v1-abc"',
              },
            }
          );
        }
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: body.operationId,
            profile: 'required',
            outcome: 'allow',
            inputSha256: sha256Hex(excerpt),
            matched: false,
            findings: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }) as typeof fetch,
    });

    expect(inspector.prefersObjectKey).toBe(true);
    const verdict = await inspector.inspect({
      tenantId: 'tenant-1',
      fileId: 'file-1',
      fileVersion: '1',
      fileName: 'board.pdf',
      mimeType: 'application/pdf',
      classification: 'confidential',
      objectKey: 'tenants/tenant-1/files/board.pdf',
      expectedSha256: expectedPdfSha,
      dlpRules: [],
    });

    expect(verdict).toEqual({ allowed: true, inspectedObjectEtag: '"etag-v1-abc"' });
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url).toBe('http://127.0.0.1:8790/v1/extract');
    expect(calls[0]!.body.objectKey).toBe('tenants/tenant-1/files/board.pdf');
    expect(calls[0]!.body.payloadBase64).toBeUndefined();
    expect(calls[1]!.url).toBe('http://127.0.0.1:8790/v1/dlp/scan');
  });

  it('throws typed integrity and not-found errors in objectKey mode', async () => {
    const notFoundInspector = createContentEngineSyncInspector({
      baseUrl: 'http://127.0.0.1:8790',
      internalToken: TOKEN,
      useObjectKey: true,
      fetchFn: (async () => new Response('missing', { status: 404 })) as typeof fetch,
    });
    await expect(
      notFoundInspector.inspect({
        tenantId: 'tenant-1',
        fileId: 'f1',
        fileVersion: '1',
        fileName: 'missing.pdf',
        mimeType: 'application/pdf',
        classification: 'confidential',
        objectKey: 'tenants/tenant-1/files/missing.pdf',
        expectedSha256: sha256Hex('x'),
        dlpRules: [],
      })
    ).rejects.toBeInstanceOf(ContentInspectorObjectNotFoundError);

    const mismatchInspector = createContentEngineSyncInspector({
      baseUrl: 'http://127.0.0.1:8790',
      internalToken: TOKEN,
      useObjectKey: true,
      fetchFn: (async (_url: string | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            schemaVersion: 1,
            operationId: body.operationId,
            extractor: 'pdf',
            charCount: 4,
            truncated: false,
            inputSha256: sha256Hex('tampered'),
            excerpt: 'evil',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }) as typeof fetch,
    });
    await expect(
      mismatchInspector.inspect({
        tenantId: 'tenant-1',
        fileId: 'f1',
        fileVersion: '1',
        fileName: 'tampered.pdf',
        mimeType: 'application/pdf',
        classification: 'confidential',
        objectKey: 'tenants/tenant-1/files/tampered.pdf',
        expectedSha256: sha256Hex('expected'),
        dlpRules: [],
      })
    ).rejects.toBeInstanceOf(ContentInspectorIntegrityError);

    const fromEnv = createSyncContentInspectorFromEnv({
      CONTENT_ENGINE_BASE_URL: 'http://127.0.0.1:8790',
      CONTENT_ENGINE_INTERNAL_TOKEN: TOKEN,
      CONTENT_ENGINE_USE_OBJECT_KEY: 'true',
    });
    expect(fromEnv?.prefersObjectKey).toBe(true);
  });
});
