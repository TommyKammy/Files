import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { ApiClientError } from '../src/lib/files-api/core';
import {
  abortPendingAttachmentUploads,
  computeAttachmentIntentSignature,
  createConcurrentIdempotentIntentRegistry,
  getOrCreateIntentKey,
  isDeterministicClientError,
  runFencedAttachmentUpload,
} from '../src/lib/files-api/idempotency-intent';
import { createAdminScimToken } from '../src/lib/files-api/admin-scim-tokens';
import {
  createAdminLegalHold,
  createAdminRetentionPolicy,
} from '../src/lib/files-api/legal-holds';
import { uploadNoteAttachment } from '../src/lib/files-api/notes';
import { createApiToken } from '../src/lib/files-api/webhooks-tokens';
import type { IdempotentIntentHandle } from '../src/lib/use-idempotent-intent';
import { createMockReact, mountHook, withModuleMocks } from './helpers/react-hook-harness';

function extractIdempotencyHeader(init?: RequestInit): string | undefined {
  const headers = init?.headers;
  if (!headers) return undefined;
  if (headers instanceof Headers) return headers.get('idempotency-key') ?? undefined;
  if (Array.isArray(headers)) {
    const match = headers.find(([k]) => k.toLowerCase() === 'idempotency-key');
    return match?.[1];
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === 'idempotency-key') return v;
  }
  return undefined;
}

async function withMockedFetch<T>(
  handler: (url: string, init?: RequestInit) => Promise<Response> | Response,
  fn: (calls: Array<{ url: string; idempotencyKey?: string }>) => Promise<T>
): Promise<T> {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; idempotencyKey?: string }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    calls.push({ url, idempotencyKey: extractIdempotencyHeader(init) });
    return handler(url, init);
  }) as typeof fetch;
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test('getOrCreateIntentKey reuses key for matching logical intent and rotates on signature change', () => {
  let seq = 0;
  const mint = () => `key-${++seq}`;

  const first = getOrCreateIntentKey(null, '["hold","folder","f1"]', mint);
  assert.deepEqual(first, { signature: '["hold","folder","f1"]', key: 'key-1' });

  const retried = getOrCreateIntentKey(first, '["hold","folder","f1"]', mint);
  assert.equal(retried.key, 'key-1');
  assert.equal(seq, 1);

  const changed = getOrCreateIntentKey(retried, '["hold","folder","f2"]', mint);
  assert.deepEqual(changed, { signature: '["hold","folder","f2"]', key: 'key-2' });
  assert.equal(seq, 2);
});

test('isDeterministicClientError distinguishes deterministic 4xx from transient failures', () => {
  for (const status of [400, 401, 403, 404, 409, 415, 422]) {
    const err = new ApiClientError(status, 'fail', 'ERR');
    assert.equal(
      isDeterministicClientError(err),
      true,
      `expected status ${status} to be deterministic`
    );
  }

  for (const status of [408, 429, 500, 502, 503, 504]) {
    const err = new ApiClientError(status, 'transient', 'TRANSIENT');
    assert.equal(
      isDeterministicClientError(err),
      false,
      `expected status ${status} to remain retryable`
    );
  }

  assert.equal(isDeterministicClientError(new TypeError('Failed to fetch')), false);
  assert.equal(isDeterministicClientError(new Error('timeout')), false);
  assert.equal(isDeterministicClientError(null), false);
});

test('useIdempotentIntent preserves key on transient errors, clears immediately on A->B->A edit, success, 4xx, reset, and unmount', async () => {
  const reactMock = createMockReact();

  await withModuleMocks<{
    useIdempotentIntent: (signature: string) => IdempotentIntentHandle;
  }>(
    { react: reactMock.react },
    path.resolve(__dirname, '../src/lib/use-idempotent-intent'),
    async (mod) => {
      const h = mountHook((sig: string) => mod.useIdempotentIntent(sig), 'sig-A' as string, reactMock);

      // Transient failures (500, 503, 408, 429, network TypeError) MUST preserve the exact same key
      const k1 = h.current.begin();
      assert.ok(k1.length > 0);
      for (const err of [
        new ApiClientError(500, 'err', 'INTERNAL'),
        new ApiClientError(503, 'err', 'UNAVAILABLE'),
        new ApiClientError(408, 'err', 'TIMEOUT'),
        new ApiClientError(429, 'err', 'RATE_LIMIT'),
        new TypeError('Failed to fetch'),
      ]) {
        h.current.markError(err);
        assert.equal(h.current.begin(), k1);
      }

      // Edit A -> B -> A WITHOUT submitting B: key MUST be cleared and rotated!
      h.render('sig-B');
      h.render('sig-A');
      const k2 = h.current.begin();
      assert.notEqual(k2, k1);

      // Success clears key
      h.current.markSuccess();
      const k3 = h.current.begin();
      assert.notEqual(k3, k2);

      // Deterministic 4xx (400, 403, 409, 422) clears key
      const seen = new Set([k1, k2, k3]);
      for (const status of [400, 403, 409, 422]) {
        const before = h.current.begin();
        h.current.markError(new ApiClientError(status, 'client err', 'ERR'));
        const after = h.current.begin();
        assert.notEqual(after, before, `status ${status} should clear key`);
        assert.equal(seen.has(after), false, `status ${status} should mint a fresh key`);
        seen.add(after);
      }

      // Explicit reset() (e.g. modal close) clears key
      const preReset = h.current.begin();
      h.current.reset();
      assert.notEqual(h.current.begin(), preReset);

      // Unmount clears key
      const preUnmount = h.current.begin();
      h.unmount();
      const hRemount = mountHook((sig: string) => mod.useIdempotentIntent(sig), 'sig-A' as string, reactMock);
      assert.notEqual(hRemount.current.begin(), preUnmount);
    }
  );
});

test('all 3 admin creation UI API callers emit exact pinned Idempotency-Key HTTP headers across retry, A->B->A, success, and 4xx', async () => {
  const reactMock = createMockReact();

  await withModuleMocks<{
    useIdempotentIntent: (signature: string) => IdempotentIntentHandle;
  }>(
    { react: reactMock.react },
    path.resolve(__dirname, '../src/lib/use-idempotent-intent'),
    async (mod) => {
      const scenarios = [
        {
          name: 'SCIM token create',
          sigA: JSON.stringify(['Okta', 'https://idp.example.test']),
          sigB: JSON.stringify(['Okta-2', 'https://idp.example.test']),
          expectedPath: '/api/admin/scim-tokens',
          invoke: (key: string) =>
            createAdminScimToken(
              { name: 'Okta', idpIssuer: 'https://idp.example.test' },
              { idempotencyKey: key }
            ),
        },
        {
          name: 'Legal Hold create',
          sigA: JSON.stringify(['Hold1', 'folder', 'f-1', null]),
          sigB: JSON.stringify(['Hold2', 'folder', 'f-1', null]),
          expectedPath: '/api/admin/legal-holds',
          invoke: (key: string) =>
            createAdminLegalHold(
              { name: 'Hold1', targetType: 'folder', targetId: 'f-1', reason: null },
              { idempotencyKey: key }
            ),
        },
        {
          name: 'Retention Policy create',
          sigA: JSON.stringify(['Ret1', 'classification', 'confidential', '365']),
          sigB: JSON.stringify(['Ret2', 'classification', 'confidential', '365']),
          expectedPath: '/api/admin/retention-policies',
          invoke: (key: string) =>
            createAdminRetentionPolicy(
              {
                name: 'Ret1',
                targetType: 'classification',
                targetValue: 'confidential',
                retentionDays: 365,
                enabled: true,
              },
              { idempotencyKey: key }
            ),
        },
        {
          name: 'API token create',
          sigA: JSON.stringify(['CI Tok', ['files:read'], '90']),
          sigB: JSON.stringify(['CI Tok 2', ['files:read'], '90']),
          expectedPath: '/api/api-tokens',
          invoke: (key: string) =>
            createApiToken(
              { name: 'CI Tok', scopes: ['files:read'], expiresInDays: 90 },
              { idempotencyKey: key }
            ),
        },
      ];

      for (const sc of scenarios) {
        let attempt = 0;
        const h = mountHook((sig: string) => mod.useIdempotentIntent(sig), sc.sigA, reactMock);
        await withMockedFetch(
          () => {
            attempt += 1;
            if (attempt === 1) {
              return new Response(JSON.stringify({ error: 'transient', code: 'UPSTREAM' }), {
                status: 503,
                headers: { 'content-type': 'application/json' },
              });
            }
            if (attempt === 3) {
              return new Response(JSON.stringify({ error: 'bad input', code: 'INVALID_REQUEST' }), {
                status: 400,
                headers: { 'content-type': 'application/json' },
              });
            }
            return new Response(JSON.stringify({ ok: true }), {
              status: 201,
              headers: { 'content-type': 'application/json' },
            });
          },
          async (calls) => {
            // 1. Transient 503 -> key preserved
            const k1 = h.current.begin();
            await assert.rejects(() => sc.invoke(k1));
            h.current.markError(new ApiClientError(503, 'transient', 'UPSTREAM'));

            // 2. Retry -> exact same Idempotency-Key header sent, then succeeds and clears
            const kRetry = h.current.begin();
            await sc.invoke(kRetry);
            h.current.markSuccess();
            assert.equal(calls[0]?.url, sc.expectedPath, sc.name);
            assert.equal(calls[1]?.idempotencyKey, calls[0]?.idempotencyKey, `${sc.name} retry keeps header`);

            // 3. After success, deterministic 400 -> clears key
            const kAfterSuccess = h.current.begin();
            assert.notEqual(kAfterSuccess, k1, `${sc.name} success rotates header`);
            await assert.rejects(() => sc.invoke(kAfterSuccess));
            h.current.markError(new ApiClientError(400, 'bad input', 'INVALID_REQUEST'));

            // 4. After 400, A -> B -> A rotates key even before submitting
            const kAfter400 = h.current.begin();
            assert.notEqual(kAfter400, kAfterSuccess, `${sc.name} 400 rotates header`);
            h.render(sc.sigB);
            h.render(sc.sigA);
            const kAfterEdit = h.current.begin();
            assert.notEqual(kAfterEdit, kAfter400, `${sc.name} A->B->A rotates header`);
            await sc.invoke(kAfterEdit);
            h.current.markSuccess();
            assert.equal(calls[3]?.idempotencyKey, kAfterEdit, `${sc.name} sends rotated header`);
          }
        );
        h.unmount();
      }
    }
  );
});

test('Notes concurrent attachment intent registry isolates concurrent uploads, distinguishes identical metadata with different bytes, and clears on loadGen change', async () => {
  let seq = 0;
  const registry = createConcurrentIdempotentIntentRegistry(() => `att-${++seq}`);

  const fileA = new File([new Uint8Array([1, 2, 3, 4])], 'same.png', {
    type: 'image/png',
    lastModified: 1700000000000,
  });
  const fileB = new File([new Uint8Array([9, 8, 7, 6])], 'same.png', {
    type: 'image/png',
    lastModified: 1700000000000,
  });

  // Same name, size, type, lastModified — different bytes MUST produce distinct signatures & keys
  const sigA = await computeAttachmentIntentSignature(1, 'note-1', fileA);
  const sigB = await computeAttachmentIntentSignature(1, 'note-1', fileB);
  assert.notEqual(sigA, sigB);

  const keyA = registry.begin(sigA);
  const keyB = registry.begin(sigB);
  assert.equal(keyA, 'att-1');
  assert.equal(keyB, 'att-2');
  assert.equal(registry.size(), 2);

  await withMockedFetch(
    () =>
      new Response(JSON.stringify({ id: 'ok', url: '/api/notes/note-1/attachments/ok' }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      }),
    async (calls) => {
      // B succeeds BEFORE A finishes -> MUST clear ONLY B, leaving A's key intact
      await uploadNoteAttachment('note-1', fileB, { idempotencyKey: keyB });
      registry.markSuccess(sigB, keyB);
      assert.equal(registry.size(), 1);

      // A encounters transient 503 -> retrying A MUST still emit keyA (att-1)
      registry.markError(sigA, keyA, new ApiClientError(503, 'unavailable', 'UNAVAILABLE'));
      const retryKeyA = registry.begin(sigA);
      assert.equal(retryKeyA, 'att-1');
      await uploadNoteAttachment('note-1', fileA, { idempotencyKey: retryKeyA });
      registry.markSuccess(sigA, retryKeyA);
      assert.equal(registry.size(), 0);

      assert.equal(calls[0]?.idempotencyKey, 'att-2');
      assert.equal(calls[1]?.idempotencyKey, 'att-1');
    }
  );

  // clearAll() on loadGen change clears all pending keys
  const sigC = await computeAttachmentIntentSignature(2, 'note-1', fileA);
  const keyC = registry.begin(sigC);
  assert.equal(registry.size(), 1);
  registry.clearAll();
  assert.equal(registry.size(), 0);
  assert.notEqual(registry.begin(sigC), keyC);
});

test('Codex R3 P2-01: delayed completion of an earlier same-signature upload never deletes a newer intent key', async () => {
  let seq = 0;
  const registry = createConcurrentIdempotentIntentRegistry(() => `K${++seq}`);
  const controllers = new Set<AbortController>();
  const file = new File([new Uint8Array([1, 2, 3])], 'dup.png', { type: 'image/png' });
  const deferreds: Array<{ key: string; resolve: () => void; reject: (err: unknown) => void }> = [];
  const emittedKeys: string[] = [];

  const start = () =>
    runFencedAttachmentUpload({
      fileId: 'note-1',
      file,
      controllers,
      registry,
      getLoadGen: () => 1,
      canEdit: () => true,
      computeSignature: async () => 'same-sig',
      upload: ({ idempotencyKey }) => {
        emittedKeys.push(idempotencyKey);
        return new Promise<string>((resolve, reject) => {
          deferreds.push({
            key: idempotencyKey,
            resolve: () => resolve('ok'),
            reject,
          });
        });
      },
    });

  // 1. A starts (K1), 2. B starts concurrently (K1)
  const pA = start();
  const pB = start();
  await new Promise((r) => setImmediate(r));

  // 3. A succeeds (clears K1)
  deferreds[0]!.resolve();
  await pA;

  // 4. C starts (mints K2)
  const pC = start();
  await new Promise((r) => setImmediate(r));

  // 5. Delayed B (K1) succeeds — MUST NOT delete C's K2!
  deferreds[1]!.resolve();
  await pB;

  // 6. C fails with transient 503 — K2 MUST survive!
  deferreds[2]!.reject(new ApiClientError(503, 'lost response', 'UNAVAILABLE'));
  await assert.rejects(() => pC);

  // 7. Retrying C MUST reuse K2 (never mint K3)
  const pCRetry = start();
  await new Promise((r) => setImmediate(r));
  deferreds[3]!.resolve();
  await pCRetry;

  assert.deepEqual(emittedKeys, ['K1', 'K1', 'K2', 'K2']);
  assert.equal(registry.size(), 0);
  assert.equal(controllers.size, 0);
});

test('Codex R3 P2-02: abort/generation change during digest sends 0 POSTs and digest failure leaks 0 controllers', async () => {
  let seq = 0;
  const registry = createConcurrentIdempotentIntentRegistry(() => `D${++seq}`);
  const controllers = new Set<AbortController>();
  const file = new File([new Uint8Array([4, 5, 6])], 'slow.png', { type: 'image/png' });
  let loadGen = 1;
  let postCount = 0;

  let resolveDigest!: (sig: string) => void;
  const pDelayed = runFencedAttachmentUpload({
    fileId: 'note-1',
    file,
    controllers,
    registry,
    getLoadGen: () => loadGen,
    canEdit: () => true,
    computeSignature: () =>
      new Promise<string>((resolve) => {
        resolveDigest = resolve;
      }),
    upload: async () => {
      postCount += 1;
      return 'ok';
    },
  });

  // Simulate loadNote() advancing loadGen + abortPendingAttachmentUploads while digest is pending
  loadGen = 2;
  abortPendingAttachmentUploads(controllers, registry);
  resolveDigest('old-gen-sig');

  await assert.rejects(() => pDelayed);
  assert.equal(postCount, 0);
  assert.equal(registry.size(), 0);
  assert.equal(controllers.size, 0);

  // Simulate file.arrayBuffer() / digest rejection -> controller MUST be cleaned up in finally
  await assert.rejects(() =>
    runFencedAttachmentUpload({
      fileId: 'note-1',
      file,
      controllers,
      registry,
      getLoadGen: () => loadGen,
      canEdit: () => true,
      computeSignature: async () => {
        throw new Error('arrayBuffer failed');
      },
      upload: async () => {
        postCount += 1;
        return 'ok';
      },
    })
  );
  assert.equal(postCount, 0);
  assert.equal(registry.size(), 0);
  assert.equal(controllers.size, 0);
});
