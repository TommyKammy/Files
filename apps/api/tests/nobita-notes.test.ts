import { applyD1Migrations } from 'cloudflare:test';
import { createBlock, createDoc } from '@nobita/core';
import { env } from 'cloudflare:workers';
import { beforeAll, describe, expect, it } from 'vitest';
import { app } from '../src/index';
import { FILES_NOTE_MIME_TYPE } from '../src/services/nobita-note';
import { purgeFileRows, type PurgeFileRow } from '../src/services/trash-purge';
import { cleanupUncommittedR2Artifacts } from '../src/services/workspace/copy-statements';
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

  it('prevents concurrent save R2 deletion race, checks owner quota, enforces required DLP fail-closed, clones attachments on duplicate, and purges note attachments', async () => {
    const testEnv = buildTestEnv();

    // Seed second editor for owner-quota test
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES ('nb-editor-2', ?, 'nb-editor-2@example.com', 'Editor Two', 'member', 'member', 'active')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('perm-nb-ed2', ?, 'folder', 'nb-fld-root', 'user', 'nb-editor-2', 'editor', 'nb-editor')`
      ).bind(TENANT_ID),
    ]);

    // 1. Create note and upload attachment
    const createRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'RaceAndCopy' }),
      }),
      testEnv
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      file: { id: string };
      note: { doc: ReturnType<typeof createDoc>; currentVersionNum: number };
    };
    const fileId = created.file.id;

    const form = new FormData();
    form.append('file', new File([PNG_BYTES], 'diagram.png', { type: 'image/png' }));
    const uploadHeaders = authHeaders('nb-editor');
    delete uploadHeaders['Content-Type'];
    const uploadRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: uploadHeaders,
        body: form,
      }),
      testEnv
    );
    expect(uploadRes.status).toBe(201);
    const uploadedAtt = (await uploadRes.json()) as { attachmentId: string; url: string };

    // 2. Concurrent saves at expectedVersion = 1 must NOT let loser delete winner's R2 object
    const docA = {
      ...created.note.doc,
      title: 'Concurrent A',
      blocks: [
        createBlock('paragraph', { text: 'winner or loser A' }),
        createBlock('image', { props: { src: uploadedAtt.url, alt: 'diagram' } }),
      ],
    };
    const docB = {
      ...created.note.doc,
      title: 'Concurrent B',
      blocks: [
        createBlock('paragraph', { text: 'winner or loser B' }),
        createBlock('image', { props: { src: uploadedAtt.url, alt: 'diagram' } }),
      ],
    };
    const [raceResA, raceResB] = await Promise.all([
      app.fetch(
        new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
          method: 'PUT',
          headers: authHeaders('nb-editor'),
          body: JSON.stringify({ doc: docA, expectedVersion: 1 }),
        }),
        testEnv
      ),
      app.fetch(
        new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
          method: 'PUT',
          headers: authHeaders('nb-editor'),
          body: JSON.stringify({ doc: docB, expectedVersion: 1 }),
        }),
        testEnv
      ),
    ]);
    const raceStatuses = [raceResA.status, raceResB.status].sort((a, b) => a - b);
    expect(raceStatuses).toEqual([200, 409]);

    const afterRaceGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(afterRaceGet.status).toBe(200);
    const afterRaceBody = (await afterRaceGet.json()) as {
      note: { doc: { title: string }; currentVersionNum: number };
    };
    expect(afterRaceBody.note.currentVersionNum).toBe(2);
    expect(['Concurrent A', 'Concurrent B']).toContain(afterRaceBody.note.doc.title);

    // 3. Non-owner editor save enforces file owner's personal quota
    await env.DB.prepare(
      `UPDATE users SET storage_quota_bytes = 10 WHERE tenant_id = ? AND id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .run();
    const largerDoc = {
      ...created.note.doc,
      title: 'Larger Note',
      blocks: [createBlock('paragraph', { text: 'x'.repeat(250) })],
    };
    const ownerQuotaExceeded = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor-2'),
        body: JSON.stringify({ doc: largerDoc, expectedVersion: 2 }),
      }),
      testEnv
    );
    expect(ownerQuotaExceeded.status).toBe(413);
    expect(((await ownerQuotaExceeded.json()) as { code?: string }).code).toBe(
      'USER_QUOTA_EXCEEDED'
    );
    await env.DB.prepare(
      `UPDATE users SET storage_quota_bytes = NULL WHERE tenant_id = ? AND id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .run();

    // 4. Required DLP profile fails closed when Content Engine is unconfigured / unsupported
    const dlpEnv = buildTestEnv({ CONTENT_ENGINE_DLP_PROFILE: 'required' });
    const blockedNoteRead = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-editor'),
      }),
      dlpEnv
    );
    expect(blockedNoteRead.status).toBe(503);

    const blockedAttRead = await app.fetch(
      new Request(`http://127.0.0.1${uploadedAtt.url}`, {
        headers: authHeaders('nb-editor'),
      }),
      dlpEnv
    );
    expect(blockedAttRead.status).toBe(503);

    const invalidDlpEnv = buildTestEnv({ CONTENT_ENGINE_DLP_PROFILE: 'bogus-profile' });
    const invalidDlpRead = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-editor'),
      }),
      invalidDlpEnv
    );
    expect(invalidDlpRead.status).toBe(500);
    const blockedAudits = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE tenant_id = ? AND target_id = ? AND action = 'file.content_delivery_blocked'`
    )
      .bind(TENANT_ID, fileId)
      .first<{ cnt: number }>();
    expect(Number(blockedAudits?.cnt ?? 0)).toBeGreaterThanOrEqual(3);

    // 5. Duplicate `.nobita.json` clones R2 JSON + attachments under copiedFile.id
    const dupRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/duplicate', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ items: [{ type: 'file', id: fileId }] }),
      }),
      testEnv
    );
    expect(dupRes.status).toBe(201);
    const dupBody = (await dupRes.json()) as {
      copiedFiles: Array<{ id: string }>;
    };
    const copyId = dupBody.copiedFiles[0].id;
    expect(copyId).not.toBe(fileId);

    const copyGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${copyId}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(copyGet.status).toBe(200);
    const copyPayload = (await copyGet.json()) as {
      note: {
        doc: {
          id: string;
          blocks: Array<{ type: string; props?: { src?: string } }>;
        };
      };
    };
    expect(copyPayload.note.doc.id).toBe(copyId);
    const copiedImgSrc = copyPayload.note.doc.blocks.find((b) => b.type === 'image')?.props?.src;
    expect(copiedImgSrc).toMatch(new RegExp(`^/api/notes/${copyId}/attachments/[A-Za-z0-9-]+$`));

    // Saving the copied note passes boundFileId validation (`INVALID_MEDIA_URL` is NOT thrown)
    const copySave = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${copyId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: copyPayload.note.doc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(copySave.status).toBe(200);

    // 6. Purging the original note deletes its `note-attachments/{fileId}/` objects without affecting the duplicate's attachment
    const srcPurgeRow = await env.DB.prepare(
      `SELECT id, folder_id, deleted_at, classification, size_bytes, upload_state, created_by
         FROM files
        WHERE tenant_id = ? AND id = ?`
    )
      .bind(TENANT_ID, fileId)
      .first<PurgeFileRow>();
    expect(srcPurgeRow).toBeTruthy();

    await purgeFileRows({
      db: testEnv.DB,
      bucket: testEnv.BUCKET,
      tenantId: TENANT_ID,
      files: [srcPurgeRow!],
      nowIso: new Date().toISOString(),
    });

    const srcAttRemaining = await testEnv.BUCKET.list({
      prefix: `tenants/${TENANT_ID}/note-attachments/${fileId}/`,
    });
    expect(srcAttRemaining.objects).toHaveLength(0);

    const copiedAttFetch = await app.fetch(
      new Request(`http://127.0.0.1${copiedImgSrc}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(copiedAttFetch.status).toBe(200);
    expect(new Uint8Array(await copiedAttFetch.arrayBuffer())).toEqual(PNG_BYTES);
  });

  it('accounts for attachment quota & storage stats, translates UNIQUE version collisions to 409, preserves committed copy R2 objects, and returns watermark policy', async () => {
    const testEnv = buildTestEnv();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, tenant_id, email, display_name, role, user_type, status)
         VALUES ('nb-previewer', ?, 'nb-previewer@example.com', 'Previewer', 'member', 'member', 'active')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('perm-nb-pv', ?, 'folder', 'nb-fld-root', 'user', 'nb-previewer', 'previewer', 'nb-editor')`
      ).bind(TENANT_ID),
    ]);

    const userStatsBefore = await env.DB.prepare(
      `SELECT COALESCE(total_bytes, 0) AS bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ bytes: number }>();
    const startUserBytes = Number(userStatsBefore?.bytes ?? 0);

    // 1. Create note -> attach image -> verify size_bytes & user_storage_stats include attachment bytes
    const createRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'QuotaWatermark' }),
      }),
      testEnv
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      file: { id: string; size_bytes: number };
      note: { doc: ReturnType<typeof createDoc> };
      requireWatermark: boolean;
      watermarkText: string | null;
    };
    expect(created.requireWatermark).toBe(false);
    expect(created.watermarkText).toBeNull();
    const fileId = created.file.id;
    const jsonSizeV1 = created.file.size_bytes;

    // Upload image attachment -> file size_bytes & user_storage_stats increase by PNG_BYTES.byteLength
    const uploadHeaders = authHeaders('nb-editor');
    delete uploadHeaders['Content-Type'];
    const form = new FormData();
    form.append('file', new File([PNG_BYTES], 'chart.png', { type: 'image/png' }));
    const attRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: uploadHeaders,
        body: form,
      }),
      testEnv
    );
    expect(attRes.status).toBe(201);
    const attBody = (await attRes.json()) as { url: string; sizeBytes: number };
    expect(attBody.sizeBytes).toBe(PNG_BYTES.byteLength);

    const fileAfterAtt = await env.DB.prepare(
      'SELECT size_bytes FROM files WHERE tenant_id = ? AND id = ?'
    )
      .bind(TENANT_ID, fileId)
      .first<{ size_bytes: number }>();
    expect(fileAfterAtt?.size_bytes).toBe(jsonSizeV1 + PNG_BYTES.byteLength);

    const userStatsAfterAtt = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();
    expect(userStatsAfterAtt?.total_bytes).toBe(startUserBytes + jsonSizeV1 + PNG_BYTES.byteLength);

    // Owner quota blocks over-quota attachment BEFORE writing R2
    await env.DB.prepare(
      `UPDATE users SET storage_quota_bytes = ? WHERE tenant_id = ? AND id = 'nb-editor'`
    )
      .bind(startUserBytes + jsonSizeV1 + PNG_BYTES.byteLength, TENANT_ID)
      .run();
    const formQuota = new FormData();
    formQuota.append('file', new File([PNG_BYTES], 'blocked.png', { type: 'image/png' }));
    const quotaAttRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}/attachments`, {
        method: 'POST',
        headers: uploadHeaders,
        body: formQuota,
      }),
      testEnv
    );
    expect(quotaAttRes.status).toBe(413);
    expect(((await quotaAttRes.json()) as { code?: string }).code).toBe('USER_QUOTA_EXCEEDED');
    await env.DB.prepare(
      `UPDATE users SET storage_quota_bytes = NULL WHERE tenant_id = ? AND id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .run();

    // Subsequent PUT preserves attachment bytes inside files.size_bytes
    const docV2 = {
      ...created.note.doc,
      title: 'QuotaWatermark v2',
      blocks: [
        createBlock('paragraph', { text: 'updated body text' }),
        createBlock('image', { props: { src: attBody.url, alt: 'chart' } }),
      ],
    };
    const saveV2 = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: docV2, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(saveV2.status).toBe(200);
    const savedV2Body = (await saveV2.json()) as {
      file: { size_bytes: number };
      note: { sizeBytes: number };
    };
    expect(savedV2Body.file.size_bytes).toBe(savedV2Body.note.sizeBytes + PNG_BYTES.byteLength);

    // 2. Watermark policy: previewer without item.download AND confidential notes both receive requireWatermark=true
    const previewerGet = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        headers: authHeaders('nb-previewer'),
      }),
      testEnv
    );
    expect(previewerGet.status).toBe(200);
    const previewerBody = (await previewerGet.json()) as {
      requireWatermark: boolean;
      watermarkText: string | null;
      permissions: { canEdit: boolean };
    };
    expect(previewerBody.permissions.canEdit).toBe(false);
    expect(previewerBody.requireWatermark).toBe(true);
    expect(previewerBody.watermarkText).toContain('nb-previewer@example.com');

    const confCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          folderId: 'nb-fld-root',
          name: 'ConfNote',
          classification: 'confidential',
        }),
      }),
      testEnv
    );
    expect(confCreate.status).toBe(201);
    const confBody = (await confCreate.json()) as {
      requireWatermark: boolean;
      watermarkText: string | null;
    };
    expect(confBody.requireWatermark).toBe(true);
    expect(confBody.watermarkText).toContain('nb-editor@example.com');

    // 3. Simulate UNIQUE(file_id, version_num) batch collision -> returns 409 VERSION_CONFLICT & cleans loser R2 key
    const r2BeforeRace = (await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${fileId}/` })).objects.length;
    const simulatedRaceDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (stmts.length >= 2) {
              // Advance current_version_num to v3 before throwing UNIQUE on v3 insert
              await target
                .prepare(
                  `UPDATE files SET current_version_num = 3, updated_by = 'nb-editor-2' WHERE tenant_id = ? AND id = ?`
                )
                .bind(TENANT_ID, fileId)
                .run();
              throw new Error('D1_ERROR: UNIQUE constraint failed: file_versions.file_id, file_versions.version_num');
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const raceCollisionRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${fileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: docV2, expectedVersion: 2 }),
      }),
      buildTestEnv({ DB: simulatedRaceDb })
    );
    expect(raceCollisionRes.status).toBe(409);
    const raceCollisionBody = (await raceCollisionRes.json()) as {
      code?: string;
      currentVersionNum?: number;
    };
    expect(raceCollisionBody.code).toBe('VERSION_CONFLICT');
    expect(raceCollisionBody.currentVersionNum).toBe(3);
    const r2AfterRace = (await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${fileId}/` })).objects.length;
    expect(r2AfterRace).toBe(r2BeforeRace);

    // 4. cleanupUncommittedR2Artifacts preserves committed batches and deletes uncommitted ones only
    const committedKey = `tenants/${TENANT_ID}/test-committed/obj.json`;
    const uncommittedKey = `tenants/${TENANT_ID}/test-uncommitted/obj.json`;
    await testEnv.BUCKET.put(committedKey, 'committed');
    await testEnv.BUCKET.put(uncommittedKey, 'uncommitted');
    await cleanupUncommittedR2Artifacts(
      testEnv.BUCKET,
      [
        { commitIndex: 0, keys: [committedKey] },
        { commitIndex: 30, keys: [uncommittedKey] },
      ],
      30
    );
    expect(await testEnv.BUCKET.get(committedKey)).not.toBeNull();
    expect(await testEnv.BUCKET.get(uncommittedKey)).toBeNull();

    // 5. Soft-delete race leaves zero orphaned file_versions & restore permits subsequent save
    const softRaceCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'SoftDeleteRace' }),
      }),
      testEnv
    );
    expect(softRaceCreate.status).toBe(201);
    const softRaceNote = (await softRaceCreate.json()) as {
      file: { id: string; size_bytes: number };
      note: { doc: ReturnType<typeof createDoc> };
    };
    const softRaceId = softRaceNote.file.id;
    let simulatedSoftDeleteFired = false;
    const softDeleteRaceDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!simulatedSoftDeleteFired && stmts.length >= 4) {
              simulatedSoftDeleteFired = true;
              await target
                .prepare(`UPDATE files SET deleted_at = ? WHERE tenant_id = ? AND id = ?`)
                .bind(new Date().toISOString(), TENANT_ID, softRaceId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const softRacePut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${softRaceId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: { ...softRaceNote.note.doc, title: 'After SoftDelete Race' },
          expectedVersion: 1,
        }),
      }),
      buildTestEnv({ DB: softDeleteRaceDb })
    );
    expect(softRacePut.status).toBe(404);
    const versionsAfterSoftRace = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM file_versions WHERE tenant_id = ? AND file_id = ?`
    )
      .bind(TENANT_ID, softRaceId)
      .first<{ cnt: number }>();
    expect(Number(versionsAfterSoftRace?.cnt ?? 0)).toBe(1);

    // Restoring note lets v2 save succeed cleanly with no orphaned v2 unique constraint collision
    await env.DB.prepare(`UPDATE files SET deleted_at = NULL WHERE tenant_id = ? AND id = ?`)
      .bind(TENANT_ID, softRaceId)
      .run();

    // 6. Concurrent attachment upload between PUT read and DB batch preserves attachment bytes in size_bytes
    let simulatedAttCommitFired = false;
    const concurrentAttDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!simulatedAttCommitFired && stmts.length >= 4) {
              simulatedAttCommitFired = true;
              await target
                .prepare(`UPDATE files SET size_bytes = size_bytes + 123 WHERE tenant_id = ? AND id = ?`)
                .bind(TENANT_ID, softRaceId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const concurrentAttDoc = {
      ...softRaceNote.note.doc,
      title: 'Preserves Concurrent Att',
      blocks: [createBlock('paragraph', { text: 'hello concurrent att' })],
    };
    const concurrentAttPut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${softRaceId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: concurrentAttDoc, expectedVersion: 1 }),
      }),
      buildTestEnv({ DB: concurrentAttDb })
    );
    expect(concurrentAttPut.status).toBe(200);
    const concurrentAttPutBody = (await concurrentAttPut.json()) as {
      file: { size_bytes: number };
      note: { sizeBytes: number };
    };
    expect(concurrentAttPutBody.file.size_bytes).toBe(concurrentAttPutBody.note.sizeBytes + 123);

    // 7. Verify workspace sync_changes actions use file.upload_complete / file.version_finalized
    const syncRows = await env.DB.prepare(
      `SELECT action FROM sync_changes WHERE tenant_id = ? AND entity_id = ? ORDER BY seq ASC`
    )
      .bind(TENANT_ID, softRaceId)
      .all<{ action: string }>();
    expect(syncRows.results.map((r) => r.action)).toEqual([
      'file.upload_complete',
      'file.version_finalized',
    ]);

    // 8. Restoring a historical note version via POST /api/files/:id/versions/:versionId/restore preserves attachment totals
    const restoreTestCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'RestoreWithAttachments' }),
      }),
      testEnv
    );
    expect(restoreTestCreate.status).toBe(201);
    const restoreCreated = (await restoreTestCreate.json()) as {
      file: { id: string; size_bytes: number; current_version_id: string };
      note: { doc: ReturnType<typeof createDoc>; sizeBytes: number };
    };
    const restoreFileId = restoreCreated.file.id;
    const v1Id = restoreCreated.file.current_version_id;
    const v1JsonSize = restoreCreated.note.sizeBytes;

    const formRestoreAtt = new FormData();
    formRestoreAtt.append('file', new File([PNG_BYTES], 'keep.png', { type: 'image/png' }));
    const restoreAttRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${restoreFileId}/attachments`, {
        method: 'POST',
        headers: uploadHeaders,
        body: formRestoreAtt,
      }),
      testEnv
    );
    expect(restoreAttRes.status).toBe(201);

    const v2LargeDoc = {
      ...restoreCreated.note.doc,
      title: 'Larger v2',
      blocks: [createBlock('paragraph', { text: 'y'.repeat(200) })],
    };
    const restorePutV2 = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${restoreFileId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: v2LargeDoc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(restorePutV2.status).toBe(200);
    const v2Body = (await restorePutV2.json()) as { note: { sizeBytes: number } };
    const v2JsonSize = v2Body.note.sizeBytes;

    const userStatsBeforeRestore = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();

    const restoredVersionRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/files/${restoreFileId}/versions/${v1Id}/restore`, {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ expectedVersion: 2 }),
      }),
      testEnv
    );
    expect(restoredVersionRes.status).toBe(200);

    const fileAfterRestore = await env.DB.prepare(
      'SELECT size_bytes FROM files WHERE tenant_id = ? AND id = ?'
    )
      .bind(TENANT_ID, restoreFileId)
      .first<{ size_bytes: number }>();
    expect(fileAfterRestore?.size_bytes).toBe(v1JsonSize + PNG_BYTES.byteLength);

    const userStatsAfterRestore = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();
    expect(userStatsAfterRestore?.total_bytes).toBe(
      Number(userStatsBeforeRestore?.total_bytes ?? 0) + (v1JsonSize - v2JsonSize)
    );

    // 9. Soft-delete race during POST /:fileId/attachments returns 404, skips stats/audit, and deletes R2 object
    const attBeforeRace = (
      await testEnv.BUCKET.list({
        prefix: `tenants/${TENANT_ID}/note-attachments/${restoreFileId}/`,
      })
    ).objects.length;
    const statsBeforeAttRace = Number(userStatsAfterRestore?.total_bytes ?? 0);

    let attRaceFired = false;
    const attRaceDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!attRaceFired && stmts.length >= 4) {
              attRaceFired = true;
              await target
                .prepare(`UPDATE files SET deleted_at = ? WHERE tenant_id = ? AND id = ?`)
                .bind(new Date().toISOString(), TENANT_ID, restoreFileId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const formRaceAtt = new FormData();
    formRaceAtt.append('file', new File([PNG_BYTES], 'orphan.png', { type: 'image/png' }));
    const attRaceRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${restoreFileId}/attachments`, {
        method: 'POST',
        headers: uploadHeaders,
        body: formRaceAtt,
      }),
      buildTestEnv({ DB: attRaceDb })
    );
    expect(attRaceRes.status).toBe(404);

    const attAfterRace = (
      await testEnv.BUCKET.list({
        prefix: `tenants/${TENANT_ID}/note-attachments/${restoreFileId}/`,
      })
    ).objects.length;
    expect(attAfterRace).toBe(attBeforeRace);

    const statsAfterAttRace = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();
    expect(statsAfterAttRace?.total_bytes).toBe(statsBeforeAttRace);

    // 10. PUT conflict paths inspect stored note under required DLP before returning currentDoc
    const conflictDlpCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'ConflictDlpGuard' }),
      }),
      testEnv
    );
    expect(conflictDlpCreate.status).toBe(201);
    const conflictDlpNote = (await conflictDlpCreate.json()) as {
      file: { id: string; name: string; size_bytes: number };
      note: { doc: ReturnType<typeof createDoc> };
    };
    const conflictDlpId = conflictDlpNote.file.id;
    const conflictDlpPutV2 = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${conflictDlpId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: { ...conflictDlpNote.note.doc, title: 'Secret v2' },
          expectedVersion: 1,
        }),
      }),
      testEnv
    );
    expect(conflictDlpPutV2.status).toBe(200);

    const requiredDlpEnv = buildTestEnv({ CONTENT_ENGINE_DLP_PROFILE: 'required' });
    const earlyConflictDlpRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${conflictDlpId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: { ...conflictDlpNote.note.doc, title: 'Stale client save' },
          expectedVersion: 1,
        }),
      }),
      requiredDlpEnv
    );
    expect(earlyConflictDlpRes.status).toBe(503);
    const earlyConflictDlpBody = (await earlyConflictDlpRes.json()) as {
      code?: string;
      currentDoc?: unknown;
    };
    expect(earlyConflictDlpBody.currentDoc).toBeUndefined();

    // Concurrent race conflict path (respondSaveConflictOrNotFound) also fails closed without leaking currentDoc
    let raceDlpFired = false;
    const raceDlpDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!raceDlpFired && stmts.length >= 4) {
              raceDlpFired = true;
              await target
                .prepare(`UPDATE files SET current_version_num = 3 WHERE tenant_id = ? AND id = ?`)
                .bind(TENANT_ID, conflictDlpId)
                .run();
              throw new Error(
                'D1_ERROR: UNIQUE constraint failed: file_versions.file_id, file_versions.version_num'
              );
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const raceConflictDlpRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${conflictDlpId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: { ...conflictDlpNote.note.doc, title: 'Race save v3' },
          expectedVersion: 2,
        }),
      }),
      buildTestEnv({ DB: raceDlpDb, CONTENT_ENGINE_DLP_PROFILE: 'required' })
    );
    expect(raceConflictDlpRes.status).toBe(503);
    const raceConflictDlpBody = (await raceConflictDlpRes.json()) as {
      currentDoc?: unknown;
    };
    expect(raceConflictDlpBody.currentDoc).toBeUndefined();

    // 11. Ordinary /api/files/upload-init with conflictPolicy: 'new_version' is disallowed for `.nobita.json` notes
    const rawOverwriteRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/upload-init', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          folderId: 'nb-fld-root',
          fileName: conflictDlpNote.file.name,
          mimeType: FILES_NOTE_MIME_TYPE,
          sizeBytes: 42,
          conflictPolicy: 'new_version',
        }),
      }),
      testEnv
    );
    expect(rawOverwriteRes.status).toBe(409);
    expect(((await rawOverwriteRes.json()) as { code?: string }).code).toBe('USE_NOTES_API');

    // 12. Concurrent classification change during PUT retries cleanly with fresh classification for stats, FTS, and watermark
    const metaRaceCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'MetaRaceNote' }),
      }),
      testEnv
    );
    expect(metaRaceCreate.status).toBe(201);
    const metaRaceNote = (await metaRaceCreate.json()) as {
      file: { id: string; size_bytes: number };
      note: { doc: ReturnType<typeof createDoc>; sizeBytes: number };
    };
    const metaRaceId = metaRaceNote.file.id;

    const tenantStatsBeforeMetaRace = await env.DB.batch([
      env.DB.prepare(
        `SELECT classification, total_bytes FROM tenant_storage_stats WHERE tenant_id = ?`
      ).bind(TENANT_ID),
    ]);
    const statsRowsBefore = (tenantStatsBeforeMetaRace[0]?.results ?? []) as Array<{
      classification: string;
      total_bytes: number;
    }>;
    const beforeInternal =
      statsRowsBefore.find((r) => r.classification === 'internal')?.total_bytes ?? 0;
    const beforeConfidential =
      statsRowsBefore.find((r) => r.classification === 'confidential')?.total_bytes ?? 0;

    let metaRaceInjected = false;
    const metaRaceDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!metaRaceInjected && stmts.length >= 4) {
              metaRaceInjected = true;
              await target
                .prepare(
                  `UPDATE files
                      SET classification = 'confidential',
                          meta_version = meta_version + 1
                    WHERE tenant_id = ? AND id = ?`
                )
                .bind(TENANT_ID, metaRaceId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const grownDoc = {
      ...metaRaceNote.note.doc,
      title: 'Grown During Classification Change',
      blocks: [createBlock('paragraph', { text: 'z'.repeat(160) })],
    };
    const metaRacePut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${metaRaceId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: grownDoc, expectedVersion: 1 }),
      }),
      buildTestEnv({ DB: metaRaceDb })
    );
    expect(metaRacePut.status).toBe(200);
    const metaRacePutBody = (await metaRacePut.json()) as {
      file: { classification: string };
      note: { sizeBytes: number };
      requireWatermark: boolean;
    };
    expect(metaRacePutBody.file.classification).toBe('confidential');
    expect(metaRacePutBody.requireWatermark).toBe(true);
    const grownDelta = metaRacePutBody.note.sizeBytes - metaRaceNote.note.sizeBytes;
    expect(grownDelta).toBeGreaterThan(0);

    const tenantStatsAfterMetaRace = (
      await env.DB.prepare(
        `SELECT classification, total_bytes FROM tenant_storage_stats WHERE tenant_id = ?`
      )
        .bind(TENANT_ID)
        .all<{ classification: string; total_bytes: number }>()
    ).results;
    const afterInternal =
      tenantStatsAfterMetaRace.find((r) => r.classification === 'internal')?.total_bytes ?? 0;
    const afterConfidential =
      tenantStatsAfterMetaRace.find((r) => r.classification === 'confidential')?.total_bytes ?? 0;
    expect(afterInternal).toBe(beforeInternal);
    expect(afterConfidential).toBe(beforeConfidential + grownDelta);

    const ftsRow = await env.DB.prepare(
      `SELECT classification FROM files_fts WHERE file_id = ?`
    )
      .bind(metaRaceId)
      .first<{ classification: string }>();
    expect(ftsRow?.classification).toBe('confidential');

    // 13. Metadata-retry loops reauthorize after concurrent folder move downgrades access (PUT & POST /attachments)
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, classification, created_by)
         VALUES ('nb-fld-readonly', ?, NULL, 'NotesReadonly', 0, 'internal', 'nb-viewer')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES (?, 'nb-fld-readonly', 'nb-fld-readonly', 0)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('perm-nb-ro-viewer', ?, 'folder', 'nb-fld-readonly', 'user', 'nb-viewer', 'owner', 'nb-viewer')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('perm-nb-ro-editor-downgrade', ?, 'folder', 'nb-fld-readonly', 'user', 'nb-editor', 'viewer', 'nb-viewer')`
      ).bind(TENANT_ID),
    ]);

    const authRaceCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'AuthRaceNote' }),
      }),
      testEnv
    );
    expect(authRaceCreate.status).toBe(201);
    const authRaceNote = (await authRaceCreate.json()) as {
      file: { id: string; size_bytes: number };
      note: { doc: ReturnType<typeof createDoc> };
    };
    const authRaceId = authRaceNote.file.id;

    const putObjBefore = (
      await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${authRaceId}/` })
    ).objects.length;

    let moveBeforePutFired = false;
    const putMoveDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!moveBeforePutFired && stmts.length >= 4) {
              moveBeforePutFired = true;
              await target
                .prepare(
                  `UPDATE files
                      SET folder_id = 'nb-fld-readonly',
                          meta_version = meta_version + 1
                    WHERE tenant_id = ? AND id = ?`
                )
                .bind(TENANT_ID, authRaceId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const authRacePut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${authRaceId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: { ...authRaceNote.note.doc, title: 'Unauthorized retry save' },
          expectedVersion: 1,
        }),
      }),
      buildTestEnv({ DB: putMoveDb })
    );
    expect(authRacePut.status).toBe(403);
    expect(moveBeforePutFired).toBe(true);

    const putObjAfter = (
      await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${authRaceId}/` })
    ).objects.length;
    expect(putObjAfter).toBe(putObjBefore);

    const fileAfterAuthRacePut = await env.DB.prepare(
      `SELECT current_version_num, size_bytes FROM files WHERE tenant_id = ? AND id = ?`
    )
      .bind(TENANT_ID, authRaceId)
      .first<{ current_version_num: number; size_bytes: number }>();
    expect(fileAfterAuthRacePut?.current_version_num).toBe(1);

    const deniedPutAudit = await env.DB.prepare(
      `SELECT action, status FROM audit_logs
        WHERE tenant_id = ? AND target_id = ? AND action = 'note.update.denied'
        ORDER BY created_at DESC LIMIT 1`
    )
      .bind(TENANT_ID, authRaceId)
      .first<{ action: string; status: string }>();
    expect(deniedPutAudit).toEqual({ action: 'note.update.denied', status: 'blocked' });

    // Move back to writable folder for attachment retry downgrade test
    await env.DB.prepare(
      `UPDATE files
          SET folder_id = 'nb-fld-root',
              meta_version = meta_version + 1
        WHERE tenant_id = ? AND id = ?`
    )
      .bind(TENANT_ID, authRaceId)
      .run();

    const attObjBefore = (
      await testEnv.BUCKET.list({
        prefix: `tenants/${TENANT_ID}/note-attachments/${authRaceId}/`,
      })
    ).objects.length;
    const statsBeforeAttMove = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();

    let moveBeforeAttFired = false;
    const attMoveDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!moveBeforeAttFired && stmts.length >= 4) {
              moveBeforeAttFired = true;
              await target
                .prepare(
                  `UPDATE files
                      SET folder_id = 'nb-fld-readonly',
                          meta_version = meta_version + 1
                    WHERE tenant_id = ? AND id = ?`
                )
                .bind(TENANT_ID, authRaceId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const { 'Content-Type': _omitContentType, ...attAuthHeaders } = authHeaders('nb-editor');
    const attDowngradeForm = new FormData();
    attDowngradeForm.append('file', new File([PNG_BYTES], 'downgraded.png', { type: 'image/png' }));
    const authRaceAtt = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${authRaceId}/attachments`, {
        method: 'POST',
        headers: attAuthHeaders,
        body: attDowngradeForm,
      }),
      buildTestEnv({ DB: attMoveDb })
    );
    expect(authRaceAtt.status).toBe(403);
    expect(moveBeforeAttFired).toBe(true);

    const attObjAfter = (
      await testEnv.BUCKET.list({
        prefix: `tenants/${TENANT_ID}/note-attachments/${authRaceId}/`,
      })
    ).objects.length;
    expect(attObjAfter).toBe(attObjBefore);

    const fileAfterAuthRaceAtt = await env.DB.prepare(
      `SELECT size_bytes FROM files WHERE tenant_id = ? AND id = ?`
    )
      .bind(TENANT_ID, authRaceId)
      .first<{ size_bytes: number }>();
    expect(fileAfterAuthRaceAtt?.size_bytes).toBe(fileAfterAuthRacePut?.size_bytes);

    const statsAfterAttMove = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();
    expect(statsAfterAttMove?.total_bytes).toBe(statsBeforeAttMove?.total_bytes);

    // 14. Save conflict reauthorizes preview/edit access before returning currentDoc
    await env.DB.batch([
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, classification, created_by)
         VALUES ('nb-fld-private', ?, NULL, 'NotesPrivate', 0, 'internal', 'nb-viewer')`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES (?, 'nb-fld-private', 'nb-fld-private', 0)`
      ).bind(TENANT_ID),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES ('perm-nb-private-viewer', ?, 'folder', 'nb-fld-private', 'user', 'nb-viewer', 'owner', 'nb-viewer')`
      ).bind(TENANT_ID),
    ]);

    const conflictAuthCreate = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'ConflictAuthGuard' }),
      }),
      testEnv
    );
    expect(conflictAuthCreate.status).toBe(201);
    const conflictAuthNote = (await conflictAuthCreate.json()) as {
      file: { id: string };
      note: { doc: ReturnType<typeof createDoc> };
    };
    const conflictAuthId = conflictAuthNote.file.id;

    const secretV2Doc = createDoc({
      id: conflictAuthId,
      title: 'ConflictAuthGuard',
      blocks: [createBlock('paragraph', { text: 'Confidential concurrent v2 body' })],
    });
    const secretV2Json = JSON.stringify(secretV2Doc);
    const secretV2Id = crypto.randomUUID();
    const secretV2Key = `tenants/${TENANT_ID}/objects/${conflictAuthId}/v2-${secretV2Id}`;
    await testEnv.BUCKET.put(secretV2Key, secretV2Json, {
      httpMetadata: { contentType: FILES_NOTE_MIME_TYPE },
    });

    const beforeConflictObjs = (
      await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${conflictAuthId}/` })
    ).objects.length;

    let conflictMoveFired = false;
    const conflictMoveDb = new Proxy(testEnv.DB, {
      get(target, prop) {
        if (prop === 'batch') {
          return async (stmts: D1PreparedStatement[]) => {
            if (!conflictMoveFired && stmts.length >= 4) {
              conflictMoveFired = true;
              await target
                .prepare(
                  `INSERT INTO file_versions (id, tenant_id, file_id, version_num, r2_object_key, size_bytes, mime_type, upload_status, uploaded_by)
                   VALUES (?, ?, ?, 2, ?, ?, ?, 'completed', 'nb-viewer')`
                )
                .bind(
                  secretV2Id,
                  TENANT_ID,
                  conflictAuthId,
                  secretV2Key,
                  Buffer.byteLength(secretV2Json, 'utf8'),
                  FILES_NOTE_MIME_TYPE
                )
                .run();
              await target
                .prepare(
                  `UPDATE files
                      SET current_version_id = ?,
                          current_version_num = 2,
                          folder_id = 'nb-fld-private',
                          meta_version = meta_version + 1
                    WHERE tenant_id = ? AND id = ?`
                )
                .bind(secretV2Id, TENANT_ID, conflictAuthId)
                .run();
            }
            return target.batch(stmts);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const conflictAuthPut = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${conflictAuthId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: {
            ...conflictAuthNote.note.doc,
            blocks: [createBlock('paragraph', { text: 'Stale write after move' })],
          },
          expectedVersion: 1,
        }),
      }),
      buildTestEnv({ DB: conflictMoveDb })
    );
    expect(conflictAuthPut.status).toBe(403);
    expect(conflictMoveFired).toBe(true);
    const conflictAuthPutBody = (await conflictAuthPut.json()) as {
      code?: string;
      currentDoc?: unknown;
    };
    expect(conflictAuthPutBody.code).toBe('FORBIDDEN');
    expect(conflictAuthPutBody.currentDoc).toBeUndefined();

    const afterConflictObjs = (
      await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/objects/${conflictAuthId}/` })
    ).objects.length;
    expect(afterConflictObjs).toBe(beforeConflictObjs);

    const deniedConflictAudit = await env.DB.prepare(
      `SELECT action, status FROM audit_logs
        WHERE tenant_id = ? AND target_id = ? AND action = 'note.update.denied'
        ORDER BY created_at DESC LIMIT 1`
    )
      .bind(TENANT_ID, conflictAuthId)
      .first<{ action: string; status: string }>();
    expect(deniedConflictAudit).toEqual({ action: 'note.update.denied', status: 'blocked' });

    // 15. Non-note files (e.g. ordinary PDF) are rejected across note routes & attachment uploads
    const ordinaryPdfId = 'nb-ordinary-pdf';
    const ordinaryPdfKey = `tenants/${TENANT_ID}/objects/${ordinaryPdfId}/v1`;
    await testEnv.BUCKET.put(ordinaryPdfKey, new Uint8Array([0x25, 0x50, 0x44, 0x46]), {
      httpMetadata: { contentType: 'application/pdf' },
    });
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO files (
           id, tenant_id, folder_id, name, extension, mime_type, size_bytes,
           upload_state, current_version_id, current_version_num, classification,
           created_by, updated_by
         ) VALUES (?, ?, 'nb-fld-root', 'report.pdf', 'pdf', 'application/pdf', 512, 'active', 'nb-pdf-v1', 1, 'internal', 'nb-editor', 'nb-editor')`
      ).bind(ordinaryPdfId, TENANT_ID),
      env.DB.prepare(
        `INSERT INTO file_versions (
           id, tenant_id, file_id, version_num, r2_object_key, size_bytes,
           mime_type, upload_status, uploaded_by
         ) VALUES ('nb-pdf-v1', ?, ?, 1, ?, 512, 'application/pdf', 'completed', 'nb-editor')`
      ).bind(TENANT_ID, ordinaryPdfId, ordinaryPdfKey),
    ]);

    const statsBeforePdfAtt = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();

    const pdfAttForm = new FormData();
    pdfAttForm.append('file', new File([PNG_BYTES], 'illegal.png', { type: 'image/png' }));
    const pdfAttRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${ordinaryPdfId}/attachments`, {
        method: 'POST',
        headers: attAuthHeaders,
        body: pdfAttForm,
      }),
      testEnv
    );
    expect(pdfAttRes.status).toBe(404);
    expect(((await pdfAttRes.json()) as { code?: string }).code).toBe('NOT_FOUND');

    const pdfAttObjs = (
      await testEnv.BUCKET.list({ prefix: `tenants/${TENANT_ID}/note-attachments/${ordinaryPdfId}/` })
    ).objects.length;
    expect(pdfAttObjs).toBe(0);

    const pdfRowAfter = await env.DB.prepare(
      `SELECT size_bytes FROM files WHERE tenant_id = ? AND id = ?`
    )
      .bind(TENANT_ID, ordinaryPdfId)
      .first<{ size_bytes: number }>();
    expect(pdfRowAfter?.size_bytes).toBe(512);

    const statsAfterPdfAtt = await env.DB.prepare(
      `SELECT total_bytes FROM user_storage_stats WHERE tenant_id = ? AND user_id = 'nb-editor'`
    )
      .bind(TENANT_ID)
      .first<{ total_bytes: number }>();
    expect(statsAfterPdfAtt?.total_bytes).toBe(statsBeforePdfAtt?.total_bytes);

    const pdfGetNoteRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${ordinaryPdfId}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(pdfGetNoteRes.status).toBe(404);

    const pdfPutNoteRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${ordinaryPdfId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: createDoc({ id: ordinaryPdfId, title: 'report.pdf', blocks: [] }),
          expectedVersion: 1,
        }),
      }),
      testEnv
    );
    expect(pdfPutNoteRes.status).toBe(404);

    const forgedMimeUploadRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/files/upload-init', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          folderId: 'nb-fld-root',
          fileName: 'forged-note.json',
          mimeType: FILES_NOTE_MIME_TYPE,
          sizeBytes: 42,
        }),
      }),
      testEnv
    );
    expect(forgedMimeUploadRes.status).toBe(409);
    expect(((await forgedMimeUploadRes.json()) as { code?: string }).code).toBe('USE_NOTES_API');

    // 16. Duplicating a note clones database-cell attachments (files, people.avatarUrl, image column) and passes subsequent edits
    const dbCopyCreateRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/notes', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ folderId: 'nb-fld-root', name: 'DbAttachmentNote' }),
      }),
      testEnv
    );
    expect(dbCopyCreateRes.status).toBe(201);
    const dbCopySrc = (await dbCopyCreateRes.json()) as {
      file: { id: string };
      note: { doc: ReturnType<typeof createDoc> };
    };
    const dbSrcId = dbCopySrc.file.id;

    const uploadAttAForm = new FormData();
    uploadAttAForm.append('file', new File([PNG_BYTES], 'cell-file.png', { type: 'image/png' }));
    const uploadAttARes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbSrcId}/attachments`, {
        method: 'POST',
        headers: attAuthHeaders,
        body: uploadAttAForm,
      }),
      testEnv
    );
    expect(uploadAttARes.status).toBe(201);
    const attAResult = (await uploadAttARes.json()) as { url: string };

    const uploadAttBForm = new FormData();
    uploadAttBForm.append('file', new File([PNG_BYTES], 'avatar.png', { type: 'image/png' }));
    const uploadAttBRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbSrcId}/attachments`, {
        method: 'POST',
        headers: attAuthHeaders,
        body: uploadAttBForm,
      }),
      testEnv
    );
    expect(uploadAttBRes.status).toBe(201);
    const attBResult = (await uploadAttBRes.json()) as { url: string };

    const dbBlockDoc = createDoc({
      id: dbSrcId,
      title: 'DbAttachmentNote',
      blocks: [
        createBlock('database', {
          props: {
            database: {
              variant: 'database',
              columns: [
                { id: 'c_files', name: 'Files', type: 'files' },
                { id: 'c_people', name: 'Owner', type: 'people' },
                { id: 'c_img', name: 'Cover', type: 'image' },
              ],
              rows: [
                {
                  id: 'r_1',
                  cells: {
                    c_files: {
                      files: [
                        {
                          id: 'f_1',
                          name: 'cell-file.png',
                          url: attAResult.url,
                          mime: 'image/png',
                          size: PNG_BYTES.byteLength,
                        },
                      ],
                    },
                    c_people: {
                      people: [
                        {
                          id: 'p_1',
                          label: 'Alice',
                          avatarUrl: attBResult.url,
                        },
                      ],
                    },
                    c_img: {
                      text: attAResult.url,
                    },
                  },
                },
              ],
            },
          },
        }),
      ],
    });

    const saveDbDocRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbSrcId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: dbBlockDoc, expectedVersion: 1 }),
      }),
      testEnv
    );
    expect(saveDbDocRes.status).toBe(200);

    // Reject disallowed external image URL or javascript: URL in database columns
    const badDbUrlDoc = createDoc({
      id: dbSrcId,
      title: 'DbAttachmentNote',
      blocks: [
        createBlock('database', {
          props: {
            database: {
              variant: 'database',
              columns: [
                { id: 'c_img', name: 'Cover', type: 'image' },
                { id: 'c_url', name: 'Link', type: 'url' },
              ],
              rows: [
                {
                  id: 'r_bad_img',
                  cells: { c_img: { text: 'https://evil.example.com/pixel.png' } },
                },
              ],
            },
          },
        }),
      ],
    });
    const badDbImgRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbSrcId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ doc: badDbUrlDoc, expectedVersion: 2 }),
      }),
      testEnv
    );
    expect(badDbImgRes.status).toBe(422);

    const dbDupRes = await app.fetch(
      new Request('http://127.0.0.1:8787/api/workspace/duplicate', {
        method: 'POST',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({ items: [{ type: 'file', id: dbSrcId }] }),
      }),
      testEnv
    );
    expect(dbDupRes.status).toBe(201);
    const dbCopyId = ((await dbDupRes.json()) as { copiedFiles: Array<{ id: string }> }).copiedFiles[0].id;
    expect(dbCopyId).not.toBe(dbSrcId);

    const dbCopyGetRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbCopyId}`, {
        headers: authHeaders('nb-editor'),
      }),
      testEnv
    );
    expect(dbCopyGetRes.status).toBe(200);
    const dbCopyPayload = (await dbCopyGetRes.json()) as {
      note: {
        currentVersionNum: number;
        doc: {
          blocks: Array<{
            id: string;
            type: string;
            text: Array<{ text: string }>;
            props: {
              database?: {
                rows: Array<{
                  cells: {
                    c_files?: { files?: Array<{ url: string }> };
                    c_people?: { people?: Array<{ avatarUrl?: string }> };
                    c_img?: { text?: string };
                  };
                }>;
              };
            };
          }>;
        };
      };
    };

    const copiedCells = dbCopyPayload.note.doc.blocks[0]?.props.database?.rows[0]?.cells;
    const clonedFileUrl = copiedCells?.c_files?.files?.[0]?.url;
    const clonedAvatarUrl = copiedCells?.c_people?.people?.[0]?.avatarUrl;
    const clonedImageColUrl = copiedCells?.c_img?.text;

    expect(clonedFileUrl).toMatch(new RegExp(`^/api/notes/${dbCopyId}/attachments/`));
    expect(clonedAvatarUrl).toMatch(new RegExp(`^/api/notes/${dbCopyId}/attachments/`));
    expect(clonedImageColUrl).toBe(clonedFileUrl);
    expect(clonedAvatarUrl).not.toBe(clonedFileUrl);

    const clonedAttAFetch = await app.fetch(
      new Request(`http://127.0.0.1:8787${clonedFileUrl}`, { headers: authHeaders('nb-editor') }),
      testEnv
    );
    expect(clonedAttAFetch.status).toBe(200);
    const clonedAttBFetch = await app.fetch(
      new Request(`http://127.0.0.1:8787${clonedAvatarUrl}`, { headers: authHeaders('nb-editor') }),
      testEnv
    );
    expect(clonedAttBFetch.status).toBe(200);

    // Editing text on the duplicated note keeps copied database cell attachments valid (no INVALID_MEDIA_URL)
    const editedCopyDoc = {
      ...dbCopyPayload.note.doc,
      blocks: [
        ...dbCopyPayload.note.doc.blocks,
        createBlock('paragraph', { text: 'Post-copy text edit' }),
      ],
    };
    const editCopyRes = await app.fetch(
      new Request(`http://127.0.0.1:8787/api/notes/${dbCopyId}`, {
        method: 'PUT',
        headers: authHeaders('nb-editor'),
        body: JSON.stringify({
          doc: editedCopyDoc,
          expectedVersion: dbCopyPayload.note.currentVersionNum,
        }),
      }),
      testEnv
    );
    expect(editCopyRes.status).toBe(200);
  });
});
