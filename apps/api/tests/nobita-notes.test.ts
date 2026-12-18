import { applyD1Migrations } from 'cloudflare:test';
import { createBlock, createDoc } from '@nobita/core';
import { env } from 'cloudflare:workers';
import { beforeAll, describe, expect, it } from 'vitest';
import { app } from '../src/index';
import { FILES_NOTE_MIME_TYPE } from '../src/services/nobita-note';
import type { OidcEnv } from '../src/types/oidc';

const TENANT_ID = 'tenant-edge-notes';

const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

function authHeaders(
  userId = 'nb-editor',
  role: 'sys_admin' | 'member' = 'member',
  tenantId = TENANT_ID
): Record<string, string> {
  return {
    'X-Dev-User-Id': userId,
    'X-Dev-User-Role': role,
    'X-Dev-Tenant-Id': tenantId,
    'X-Dev-User-Email': `${userId}@example.com`,
    'Content-Type': 'application/json',
  };
}

function buildTestEnv(overrides: Partial<OidcEnv> = {}): OidcEnv {
  return {
    ...env,
    ENVIRONMENT: 'local',
    ALLOW_DEV_AUTH: 'true',
    APP_ORIGIN: 'http://127.0.0.1:8787',
    STORAGE_MODE: 'local_proxy',
    LOCAL_PROXY_SECRET: 'test-notes-secret',
    JOBS_QUEUE: { send: async () => {} } as unknown as Queue,
    ...overrides,
  } as OidcEnv;
}

describe('Edge API /api/notes (Nobita Files Notes on D1 + R2)', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO tenants (id, name, slug, storage_quota_bytes)
         VALUES (?, 'Notes Org', 'notes-org', 10000000)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES
           ('nb-editor', ?, 'nb-editor@example.com', 'Editor', 'member', 'member', 'active'),
           ('nb-viewer', ?, 'nb-viewer@example.com', 'Viewer', 'member', 'member', 'active'),
           ('nb-stranger', ?, 'nb-stranger@example.com', 'Stranger', 'member', 'member', 'active')`
      ).bind(TENANT_ID, TENANT_ID, TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, classification, created_by)
         VALUES ('nb-fld-root', ?, NULL, 'NotesRoot', 0, 'internal', 'nb-editor')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES (?, 'nb-fld-root', 'nb-fld-root', 0)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES
           ('perm-nb-ed', ?, 'folder', 'nb-fld-root', 'user', 'nb-editor', 'editor', 'nb-editor'),
           ('perm-nb-vw', ?, 'folder', 'nb-fld-root', 'user', 'nb-viewer', 'viewer', 'nb-editor')`
      ).bind(TENANT_ID, TENANT_ID),
    ]);
  });

  it('creates, reads, saves (with 409 conflict & XSS checks), handles future schema versions safely, and secures attachments', async () => {
    const testEnv = buildTestEnv();

    // 1. Viewer cannot create a note (403)
    const viewerCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-viewer'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'Denied' }),
      }),
      testEnv
    );
    expect(viewerCreate.status).toBe(403);

    // 2. Editor creates `.nobita.json` note
    const createRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: '週次メモ' }),
      }),
      testEnv
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      file: { id: string; name: string; mime_type: string; classification: string };
      note: { currentVersionNum: number };
      permissions: { canEdit: boolean };
    };
    expect(created.file.name).toBe('週次メモ.nobita.json');
    expect(created.file.mime_type).toBe(FILES_NOTE_MIME_TYPE);
    expect(created.file.classification).toBe('internal');
    expect(created.note.currentVersionNum).toBe(1);
    expect(created.permissions.canEdit).toBe(true);

    const fileId = created.file.id;

    // 3. Viewer reads note as read-only; Stranger receives 403
    const viewerGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-viewer'),
      }),
      testEnv
    );
    expect(viewerGet.status).toBe(200);
    expect(viewerGet.headers.get('cache-control')).toBe('private, no-store');
    expect(
      ((await viewerGet.json()) as { permissions: { canEdit: boolean } }).permissions.canEdit
    ).toBe(false);

    const strangerGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-stranger'),
      }),
      testEnv
    );
    expect(strangerGet.status).toBe(403);

    // 4. Attachment upload validates MIME + magic bytes and serves with nosniff + sandbox
    const svgReject = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: {
          ...authHeaders('nb-editor'),
          'Content-Type': 'image/svg+xml',
        },
        body: '<svg onload="alert(1)"/>',
      }),
      testEnv
    );
    expect(svgReject.status).toBe(415);

    const spoofReject = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: {
          ...authHeaders('nb-editor'),
          'Content-Type': 'image/png',
        },
        body: '<script>alert(1)</script>',
      }),
      testEnv
    );
    expect(spoofReject.status).toBe(415);

    const pngUpload = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: {
          'X-Dev-User-Id': 'nb-editor',
          'X-Dev-User-Role': 'member',
          'X-Dev-Tenant-Id': TENANT_ID,
          'X-Dev-User-Email': 'nb-editor@example.com',
          'Content-Type': 'image/png',
          'X-File-Name': 'capture.png',
        },
        body: PNG_BYTES,
      }),
      testEnv
    );
    expect(pngUpload.status).toBe(201);
    const att = (await pngUpload.json()) as { attachmentId: string; url: string };

    const attFetch = await app.fetch(
      new Request(`http://127.0.0.1:8787${att.url}`, {
        headers: authHeaders('nb-viewer'),
      }),
      testEnv
    );
    expect(attFetch.status).toBe(200);
    expect(attFetch.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
    expect(attFetch.headers.get('x-content-type-options')).toBe('nosniff');

    // 5. XSS link / external image URL rejected (422); valid doc save increments version -> v2
    const xssDoc = createDoc({
      id: fileId,
      title: 'XSS Attempt',
      blocks: [
        createBlock('paragraph', {
          text: [{ text: 'bad', marks: { link: 'javascript:alert(1)' } }],
        }),
      ],
    });
    const xssSave = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: xssDoc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(xssSave.status).toBe(422);

    const v2Doc = createDoc({
      id: fileId,
      title: '週次メモ v2',
      blocks: [
        createBlock('paragraph', { text: '議事録を更新しました' }),
        createBlock('image', { props: { src: att.url, alt: 'capture' } }),
      ],
    });
    const saveV2 = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: v2Doc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(saveV2.status).toBe(200);
    expect(
      ((await saveV2.json()) as { note: { currentVersionNum: number } }).note.currentVersionNum
    ).toBe(2);

    // 6. Stale expectedVersion=1 returns 409 VERSION_CONFLICT with currentDoc
    const conflictRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: v2Doc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(conflictRes.status).toBe(409);
    const conflictBody = (await conflictRes.json()) as {
      code?: string;
      currentVersionNum?: number;
      currentDoc?: { title?: string };
    };
    expect(conflictBody.code).toBe('VERSION_CONFLICT');
    expect(conflictBody.currentVersionNum).toBe(2);
    expect(conflictBody.currentDoc?.title).toBe('週次メモ v2');

    // 7. Viewer cannot write (403)
    const viewerPut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-viewer'),
        body: JSON.stringify({ doc: v2Doc, expectedVersion: 2 }),
      }),
      testEnv
    );
    expect(viewerPut.status).toBe(403);

    // 8. Unsupported version (> 1) stored in R2 is returned read-only without overwriting bytes
    const futureRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'FutureNote' }),
      }),
      testEnv
    );
    const futureCreated = (await futureRes.json()) as { file: { id: string } };
    const r2Key = `tenants/${TENANT_ID}/objects/${futureCreated.file.id}/v1`;
    await testEnv.BUCKET.put(
      r2Key,
      JSON.stringify({ version: 2, id: futureCreated.file.id, title: 'Future v2', blocks: [] }),
      { httpMetadata: { contentType: FILES_NOTE_MIME_TYPE } }
    );

    const futureGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${futureCreated.file.id}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(futureGet.status).toBe(200);
    const futureBody = (await futureGet.json()) as {
      note: { unsupportedVersion: boolean; rawBytesPreserved: boolean; docSchemaVersion: number };
      permissions: { canEdit: boolean };
    };
    expect(futureBody.note.unsupportedVersion).toBe(true);
    expect(futureBody.note.rawBytesPreserved).toBe(true);
    expect(futureBody.note.docSchemaVersion).toBe(2);
    expect(futureBody.permissions.canEdit).toBe(false);

    const futureOverwrite = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${futureCreated.file.id}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: v2Doc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(futureOverwrite.status).toBe(422);
  });
});
