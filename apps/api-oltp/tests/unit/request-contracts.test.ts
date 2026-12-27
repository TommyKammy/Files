import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Hono } from 'hono';
import { describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import { createOltpApp } from '../../src/app.js';
import type { OltpDatabase } from '../../src/db/types.js';
import {
  findUnknownObjectFields,
  findUnknownQueryParams,
  isAuthExemptRoute,
  REQUEST_CONTRACTS,
  validateRequestAgainstContract,
} from '../../src/security/request-contracts.js';

describe('C-05d request-contracts (Issue #49)', () => {
  it('covers 100% of non-exempt /api/* and /v1/oltp/* routes in createOltpApp with zero stale entries', () => {
    const app = createOltpApp({
      db: {} as Kysely<OltpDatabase>,
      // Intentionally omit allowTestHeaderAuth / allowDevAuth so test stays production-safe.
    });

    const registeredRoutes = new Set<string>();
    for (const r of app.routes) {
      if (r.method === 'ALL') continue;
      if (r.path.includes('*')) continue;
      if (isAuthExemptRoute(r.method, r.path)) continue;
      registeredRoutes.add(`${r.method.toUpperCase()} ${r.path}`);
    }

    const missing: string[] = [];
    for (const routeKey of registeredRoutes) {
      if (!REQUEST_CONTRACTS.has(routeKey)) {
        missing.push(routeKey);
      }
    }

    const stale: string[] = [];
    for (const contractKey of REQUEST_CONTRACTS.keys()) {
      if (!registeredRoutes.has(contractKey)) {
        stale.push(contractKey);
      }
    }

    expect(missing, `Routes missing request contract: ${missing.join(', ')}`).toEqual([]);
    expect(stale, `Stale contracts with no matching route: ${stale.join(', ')}`).toEqual([]);
    expect(registeredRoutes.size).toBeGreaterThan(150);
  });

  it('finds unknown query parameters without exposing values and sanitizes displayed names', () => {
    const unknown = findUnknownQueryParams(
      'https://example.test/api/search?q=hello&classifiction=secret-value-123&bad%0Akey=x',
      new Set(['q', 'classification'])
    );
    expect(unknown).toEqual(['classifiction', 'badkey']);
    expect(JSON.stringify(unknown)).not.toContain('secret-value-123');
  });

  it('finds unknown top-level, nested, and array-of-object fields while deferring restricted catalog keys', () => {
    const nestedUnknown = findUnknownObjectFields(
      {
        submissionId: 'sub-1',
        audience: 'internal',
        body: { format: 'plain', text: 'ok', spoofed: 'val' },
        extra: 'secret',
      },
      {
        allowedKeys: new Set(['submissionId', 'audience', 'body']),
        nested: { body: { allowedKeys: new Set(['format', 'text']) } },
      }
    );
    expect(nestedUnknown).toEqual(['body.spoofed', 'extra']);

    const arrayUnknown = findUnknownObjectFields(
      { items: [{ id: '1', bogus: true }] },
      {
        allowedKeys: new Set(['items']),
        arrayItems: { items: { allowedKeys: new Set(['id']) } },
      }
    );
    expect(arrayUnknown).toEqual(['items[0].bogus']);

    const deferred = findUnknownObjectFields(
      { advancedRolesEnabled: true, siemHmacKeyEncrypted: 'should-defer', reallyUnknown: 1 },
      {
        allowedKeys: new Set(['advancedRolesEnabled']),
        deferredRestrictedKeys: new Set(['siemHmacKeyEncrypted']),
      }
    );
    expect(deferred).toEqual(['reallyUnknown']);
  });

  it('enforces strict query & JSON validation via Hono middleware without echoing submitted values', async () => {
    const app = new Hono();
    app.use('/api/*', async (c, next) => {
      const invalid = await validateRequestAgainstContract(c);
      if (invalid) return invalid;
      await next();
    });
    app.post('/api/files/upload-init', async (c) => {
      const body = await c.req.json().catch(() => null);
      if (!body) return c.json({ error: 'Invalid JSON', code: 'INVALID_REQUEST' }, 400);
      return c.json({ ok: true, comment: body.comment ?? null });
    });
    app.get('/api/search', (c) => c.json({ ok: true, q: c.req.query('q') ?? '' }));
    app.post('/api/api-tokens', async (c) => c.json({ ok: true, body: await c.req.json() }));
    app.get('/api/shared-items', (c) => c.json({ items: [], limit: c.req.query('limit') }));
    app.get('/api/notifications', (c) => c.json({ notifications: [], unreadOnly: c.req.query('unreadOnly') }));
    app.get('/api/files/:fileId/versions', (c) => c.json({ versions: [], cursor: c.req.query('cursor') }));
    app.post('/api/recents/touch', async (c) => c.json({ ok: true, body: await c.req.json().catch(() => null) }));
    app.get('/api/files/:fileId/content-url', (c) => c.json({ intent: c.req.query('intent') }));
    app.get('/api/folders/trash', (c) => c.json({ items: [], sort: c.req.query('sort') ?? null }));
    app.get('/api/auth/me', (c) => c.json({ ok: true }));
    app.get('/api/auth/tos', (c) => c.json({ ok: true }));

    // Unknown body field rejected with 422 and NO submitted value leaked.
    const secretVal = 'TOP_SECRET_VALUE_SHOULD_NOT_LEAK';
    const badBodyRes = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        folderId: 'f1',
        fileName: 'a.txt',
        sizeBytes: 10,
        expectedVersion: secretVal,
      }),
    });
    expect(badBodyRes.status).toBe(422);
    const badBodyText = await badBodyRes.text();
    expect(badBodyText).toContain('expectedVersion');
    expect(badBodyText).not.toContain(secretVal);

    // Unknown query param rejected with 422 and NO submitted value leaked.
    const badQueryRes = await app.request(`/api/search?classifiction=${secretVal}`);
    expect(badQueryRes.status).toBe(422);
    const badQueryText = await badQueryRes.text();
    expect(badQueryText).toContain('classifiction');
    expect(badQueryText).not.toContain(secretVal);

    // Preserves API token 400 UNKNOWN_FIELD contract.
    const badTokenRes = await app.request('/api/api-tokens', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'tok', extra: secretVal }),
    });
    expect(badTokenRes.status).toBe(400);
    const badTokenJson = (await badTokenRes.json()) as { code: string; unknownFields: string[] };
    expect(badTokenJson.code).toBe('UNKNOWN_FIELD');
    expect(badTokenJson.unknownFields).toEqual(['extra']);

    // Malformed JSON is deferred so route handler can return 400 INVALID_REQUEST.
    const malformedRes = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{not-json',
    });
    expect(malformedRes.status).toBe(400);

    // Web UI payloads / query params are all accepted.
    const uploadOk = await app.request('/api/files/upload-init', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        folderId: 'f1',
        fileName: 'a.txt',
        mimeType: 'text/plain',
        sizeBytes: 10,
        conflictPolicy: 'fail',
        comment: 'Initial upload',
      }),
    });
    expect(uploadOk.status).toBe(200);
    expect(await uploadOk.json()).toEqual({ ok: true, comment: 'Initial upload' });

    expect((await app.request('/api/shared-items?limit=25')).status).toBe(200);
    expect((await app.request('/api/notifications?limit=20&unreadOnly=true')).status).toBe(200);
    expect((await app.request('/api/files/f1/versions?limit=20&cursor=c1')).status).toBe(200);
    expect((await app.request('/api/files/f1/content-url?intent=download')).status).toBe(200);
    expect(
      (
        await app.request('/api/recents/touch', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ itemType: 'file', itemId: 'f1', action: 'view' }),
        })
      ).status
    ).toBe(200);

    // P1-01: Trash list default & filtered query parameters accepted; unknown rejected.
    expect((await app.request('/api/folders/trash?limit=50&sort=deletedAt_desc')).status).toBe(200);
    expect(
      (
        await app.request(
          '/api/folders/trash?limit=50&cursor=c1&query=q&type=file&deletedBy=u1&deletedFrom=2026-01-01&deletedTo=2026-12-31&sort=deletedAt_asc'
        )
      ).status
    ).toBe(200);
    expect((await app.request('/api/folders/trash?bogus=1')).status).toBe(422);

    // P2-01: Search ownerId and tag filters accepted.
    expect((await app.request('/api/search?ownerId=u1&tag=quarterly')).status).toBe(200);

    // P2-03: Auth-component endpoints exempt; authenticated /me read endpoints strictly validated.
    expect(isAuthExemptRoute('POST', '/auth/dev-login')).toBe(true);
    expect(isAuthExemptRoute('GET', '/auth/login')).toBe(true);
    expect(isAuthExemptRoute('GET', '/auth/callback')).toBe(true);
    expect(isAuthExemptRoute('POST', '/auth/logout')).toBe(true);
    expect(isAuthExemptRoute('GET', '/api/auth/me')).toBe(false);
    expect(isAuthExemptRoute('GET', '/v1/oltp/auth/me')).toBe(false);
    expect((await app.request('/api/auth/me')).status).toBe(200);
    expect((await app.request('/api/auth/me?bogus=1')).status).toBe(422);
    // P3-01: /api/auth/tos is also strictly validated (not exempt).
    expect(isAuthExemptRoute('GET', '/api/auth/tos')).toBe(false);
    expect((await app.request('/api/auth/tos')).status).toBe(200);
    expect((await app.request('/api/auth/tos?bogus=1')).status).toBe(422);
  });

  it('P0-01: compiled dist/server.js imports cleanly in native Node ESM without TDZ/circular errors', () => {
    const apiOltpRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
    const out = execFileSync(
      process.execPath,
      ['--input-type=module', '-e', "await import('./dist/server.js'); console.log('ESM_IMPORT_OK')"],
      {
        cwd: apiOltpRoot,
        encoding: 'utf8',
        env: { ...process.env, NODE_ENV: 'test' },
      }
    );
    expect(out.trim()).toBe('ESM_IMPORT_OK');
  });

  it('rejects oversized and unreadable JSON bodies centrally (413/400) without cloning or calling downstream handlers', async () => {
    const app = new Hono();
    let downstreamCalls = 0;
    app.use('*', async (c, next) => {
      const rejected = await validateRequestAgainstContract(c);
      if (rejected) return rejected;
      await next();
    });

    app.post('/api/folders', async (c) => {
      downstreamCalls += 1;
      return c.json({ ok: true, body: await c.req.json() }, 201);
    });
    app.post('/v1/oltp/governance/rules', async (c) => {
      downstreamCalls += 1;
      return c.json({ ok: true, body: await c.req.json() }, 201);
    });
    app.post('/api/notes', async (c) => {
      downstreamCalls += 1;
      return c.json({ ok: true, body: await c.req.json() }, 201);
    });

    // 1. Ordinary JSON route with NO size guard of its own (2,097,153-byte body, with & without Content-Length).
    const prefix = '{"name":"ok"';
    const suffix = '}';
    const hugeFolderPayload = prefix + ' '.repeat(2_097_153 - prefix.length - suffix.length) + suffix;
    expect(Buffer.byteLength(hugeFolderPayload, 'utf8')).toBe(2_097_153);

    const folderNoCl = await app.request('/api/folders', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: hugeFolderPayload,
    });
    expect(folderNoCl.status).toBe(413);
    expect(await folderNoCl.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(downstreamCalls).toBe(0);

    const folderWithClReq = new Request('http://127.0.0.1/api/folders', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(hugeFolderPayload, 'utf8')),
      },
      body: hugeFolderPayload,
    });
    let folderCloneCalls = 0;
    const origFolderClone = folderWithClReq.clone.bind(folderWithClReq);
    Object.defineProperty(folderWithClReq, 'clone', {
      value: () => {
        folderCloneCalls += 1;
        return origFolderClone();
      },
    });
    const folderWithCl = await app.fetch(folderWithClReq);
    expect(folderWithCl.status).toBe(413);
    expect(await folderWithCl.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(folderCloneCalls).toBe(0);
    expect(downstreamCalls).toBe(0);

    // 2. Governance rule route (maxBodyBytes = 69,632): no CL, explicit CL with clone spy, and multi-chunk stream.
    const hugeRulePayload = JSON.stringify({ rule: { title: 'a'.repeat(75_000) } });

    const ruleNoCl = await app.request('/v1/oltp/governance/rules', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: hugeRulePayload,
    });
    expect(ruleNoCl.status).toBe(413);
    expect(await ruleNoCl.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(downstreamCalls).toBe(0);

    const ruleWithClReq = new Request('http://127.0.0.1/v1/oltp/governance/rules', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(hugeRulePayload, 'utf8')),
      },
      body: hugeRulePayload,
    });
    let ruleCloneCalls = 0;
    const origRuleClone = ruleWithClReq.clone.bind(ruleWithClReq);
    Object.defineProperty(ruleWithClReq, 'clone', {
      value: () => {
        ruleCloneCalls += 1;
        return origRuleClone();
      },
    });
    const ruleWithCl = await app.fetch(ruleWithClReq);
    expect(ruleWithCl.status).toBe(413);
    expect(await ruleWithCl.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(ruleCloneCalls).toBe(0);
    expect(downstreamCalls).toBe(0);

    let chunkIndex = 0;
    const chunkPayload = new Uint8Array(10_000).fill(0x61);
    const multiChunkBody = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (chunkIndex < 8) {
          chunkIndex += 1;
          controller.enqueue(chunkPayload);
          return;
        }
        controller.close();
      },
    });
    const ruleStreamReq = new Request('http://127.0.0.1/v1/oltp/governance/rules', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: multiChunkBody,
      duplex: 'half',
    } as RequestInit & { duplex: 'half' });
    const ruleStreamRes = await app.fetch(ruleStreamReq);
    expect(ruleStreamRes.status).toBe(413);
    expect(await ruleStreamRes.json()).toMatchObject({ code: 'PAYLOAD_TOO_LARGE' });
    expect(downstreamCalls).toBe(0);

    // 3. Note route preserves route-specific NOTE_TOO_LARGE code and skips clone when Content-Length is oversized.
    const oversizedNoteCl = String(2 * 1024 * 1024 + 16_384 + 1);
    const noteReq = new Request('http://127.0.0.1/api/notes', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': oversizedNoteCl,
      },
      body: '{}',
    });
    let noteCloneCalls = 0;
    const origNoteClone = noteReq.clone.bind(noteReq);
    Object.defineProperty(noteReq, 'clone', {
      value: () => {
        noteCloneCalls += 1;
        return origNoteClone();
      },
    });
    const noteRes = await app.fetch(noteReq);
    expect(noteRes.status).toBe(413);
    expect(await noteRes.json()).toMatchObject({ code: 'NOTE_TOO_LARGE' });
    expect(noteCloneCalls).toBe(0);
    expect(downstreamCalls).toBe(0);

    // 4. Unreadable bodies (clone failure and stream error) fail closed with 400 INVALID_REQUEST.
    const cloneFailReq = new Request('http://127.0.0.1/api/folders', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"name":"ok"}',
    });
    Object.defineProperty(cloneFailReq, 'clone', {
      value: () => {
        throw new Error('simulated clone failure');
      },
    });
    const cloneFailRes = await app.fetch(cloneFailReq);
    expect(cloneFailRes.status).toBe(400);
    expect(await cloneFailRes.json()).toMatchObject({ code: 'INVALID_REQUEST' });
    expect(downstreamCalls).toBe(0);

    const errorStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.error(new Error('simulated stream failure'));
      },
    });
    const streamFailReq = new Request('http://127.0.0.1/api/folders', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: errorStream,
      duplex: 'half',
    } as RequestInit & { duplex: 'half' });
    const streamFailRes = await app.fetch(streamFailReq);
    expect(streamFailRes.status).toBe(400);
    expect(await streamFailRes.json()).toMatchObject({ code: 'INVALID_REQUEST' });
    expect(downstreamCalls).toBe(0);
  });
});
