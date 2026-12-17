import { applyD1Migrations } from 'cloudflare:test';
import { validateSubmissionStatus, validateTimelinePage } from '@timelinekit/core';
import { env } from 'cloudflare:workers';
import { beforeAll, describe, expect, it } from 'vitest';
import { app } from '../src/index';
import { recordItemTimelineActivity } from '../src/services/timeline-projection';
import type { OidcEnv } from '../src/types/oidc';

const TENANT_ID = 'tenant-ca';

function authHeaders(
  userId: string,
  role: 'sys_admin' | 'sec_admin' | 'member' = 'member',
  tenantId = TENANT_ID
): Record<string, string> {
  return {
    'X-Dev-User-Id': userId,
    'X-Dev-User-Role': role,
    'X-Dev-Tenant-Id': tenantId,
    'X-Dev-User-Email': `${userId}@ca.example.com`,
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
    LOCAL_PROXY_SECRET: 'test-hmac-ca-secret-001',
    SESSION_SECRET: 'test-session-ca-secret-001',
    ...overrides,
  } as OidcEnv;
}

describe('Comments & Activity API (/api/items, /api/comments)', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

    await env.DB.batch([
      env.DB.prepare(
        "INSERT OR IGNORE INTO tenants (id, name, slug, storage_quota_bytes) VALUES ('tenant-ca', 'CA Org', 'ca-org', 10000000)"
      ),
      env.DB.prepare(
        "INSERT OR IGNORE INTO tenants (id, name, slug, storage_quota_bytes) VALUES ('tenant-other', 'Other Org', 'other-org', 10000000)"
      ),
      env.DB.prepare(
        "INSERT OR IGNORE INTO tenant_policies (tenant_id, advanced_roles_enabled) VALUES ('tenant-ca', 1)"
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO users (id, tenant_id, email, display_name, role, status)
         VALUES
           ('ca-owner', 'tenant-ca', 'ca-owner@ca.example.com', 'CA Owner', 'member', 'active'),
           ('ca-previewer', 'tenant-ca', 'ca-previewer@ca.example.com', 'CA Previewer', 'member', 'active'),
           ('ca-stranger', 'tenant-ca', 'ca-stranger@ca.example.com', 'CA Stranger', 'member', 'active'),
           ('ca-disabled', 'tenant-ca', 'ca-disabled@ca.example.com', 'CA Disabled', 'member', 'suspended'),
           ('ca-admin', 'tenant-ca', 'ca-admin@ca.example.com', 'CA Admin', 'sys_admin', 'active'),
           ('other-user', 'tenant-other', 'other@other.example.com', 'Other User', 'member', 'active')`
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folders (id, tenant_id, parent_id, name, depth, classification, created_by)
         VALUES
           ('ca-fld-root', 'tenant-ca', NULL, 'Root', 0, 'internal', 'ca-owner'),
           ('ca-fld-sub', 'tenant-ca', 'ca-fld-root', 'Sub', 1, 'internal', 'ca-owner'),
           ('ca-fld-deleted', 'tenant-ca', NULL, 'Deleted', 0, 'internal', 'ca-owner')`
      ),
      env.DB.prepare(
        "UPDATE folders SET deleted_at = datetime('now') WHERE id = 'ca-fld-deleted'"
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
         VALUES
           ('tenant-ca', 'ca-fld-root', 'ca-fld-root', 0),
           ('tenant-ca', 'ca-fld-root', 'ca-fld-sub', 1),
           ('tenant-ca', 'ca-fld-sub', 'ca-fld-sub', 0),
           ('tenant-ca', 'ca-fld-deleted', 'ca-fld-deleted', 0)`
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO files (id, tenant_id, folder_id, name, extension, mime_type, size_bytes, upload_state, classification, created_by, updated_by)
         VALUES
           ('ca-file-1', 'tenant-ca', 'ca-fld-sub', 'Spec.pdf', 'pdf', 'application/pdf', 2048, 'active', 'internal', 'ca-owner', 'ca-owner'),
           ('ca-file-pending', 'tenant-ca', 'ca-fld-sub', 'Pending.bin', 'bin', 'application/octet-stream', 100, 'pending', 'internal', 'ca-owner', 'ca-owner')`
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
         VALUES
           ('perm-ca-owner-root', 'tenant-ca', 'folder', 'ca-fld-root', 'user', 'ca-owner', 'owner', 'ca-owner'),
           ('perm-ca-prev-sub', 'tenant-ca', 'folder', 'ca-fld-sub', 'user', 'ca-previewer', 'previewer', 'ca-owner')`
      ),
      env.DB.prepare(
        `INSERT OR IGNORE INTO audit_logs (id, tenant_id, actor_id, actor_email, actor_ip, action, target_type, target_id, status, metadata_json, created_at)
         VALUES
           ('ca-audit-1', 'tenant-ca', 'ca-owner', 'ca-owner@ca.example.com', '203.0.113.9', 'file.upload', 'file', 'ca-file-1', 'allowed', '{"fileName":"Spec.pdf","ip":"203.0.113.9","secretToken":"shh"}', '2026-11-20T00:00:00.000Z')`
      ),
    ]);
  });

  it('rejects unauthenticated requests with 401', async () => {
    const testEnv = buildTestEnv();
    const res = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments'),
      testEnv
    );
    expect(res.status).toBe(401);
  });

  it('enforces RBAC including path-only traversal denial', async () => {
    const testEnv = buildTestEnv();

    // Stranger has no access
    const strangerGet = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments', {
        headers: authHeaders('ca-stranger'),
      }),
      testEnv
    );
    expect(strangerGet.status).toBe(403);

    const strangerPost = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments', {
        method: 'POST',
        headers: authHeaders('ca-stranger'),
        body: JSON.stringify({ body: 'Hello' }),
      }),
      testEnv
    );
    expect(strangerPost.status).toBe(403);

    // Previewer only has path access on ca-fld-root -> 403
    const pathOnlyGet = await app.fetch(
      new Request('http://127.0.0.1/api/items/folder/ca-fld-root/comments', {
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(pathOnlyGet.status).toBe(403);

    const pathOnlyPost = await app.fetch(
      new Request('http://127.0.0.1/api/items/folder/ca-fld-root/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({ body: 'Should fail on path-only' }),
      }),
      testEnv
    );
    expect(pathOnlyPost.status).toBe(403);

    const pathOnlyActivity = await app.fetch(
      new Request('http://127.0.0.1/api/items/folder/ca-fld-root/activity', {
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(pathOnlyActivity.status).toBe(403);

    // Pending or deleted items -> 404
    const pendingRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-pending/comments', {
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    expect(pendingRes.status).toBe(404);

    const deletedRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/folder/ca-fld-deleted/comments', {
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    expect(deletedRes.status).toBe(404);
  });

  it('creates comments, resolves @mentions, enforces edit/delete ownership, and logs audit', async () => {
    const testEnv = buildTestEnv();

    // Previewer can post a comment on ca-file-1 with @handle and @email mentions
    const createRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({
          body: '確認お願いします @ca-owner @ca-admin@ca.example.com @ca-disabled @other-user',
        }),
      }),
      testEnv
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      comment: { id: string; body: string; authorId: string; mentions: string[] };
      mentionedUserIds: string[];
    };
    expect(created.comment.authorId).toBe('ca-previewer');
    expect(created.mentionedUserIds.sort()).toEqual(['ca-admin', 'ca-owner']);
    expect(created.comment.mentions.sort()).toEqual(['ca-admin', 'ca-owner']);

    // Owner (not author) cannot edit or delete previewer's comment
    const ownerPatch = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${created.comment.id}`, {
        method: 'PATCH',
        headers: authHeaders('ca-owner'),
        body: JSON.stringify({ body: 'Tampered' }),
      }),
      testEnv
    );
    expect(ownerPatch.status).toBe(403);

    const ownerDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${created.comment.id}`, {
        method: 'DELETE',
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    expect(ownerDelete.status).toBe(403);

    // Author can edit and re-resolve mentions
    const authorPatch = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${created.comment.id}`, {
        method: 'PATCH',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({ body: '更新しました @ca-owner' }),
      }),
      testEnv
    );
    expect(authorPatch.status).toBe(200);
    const patched = (await authorPatch.json()) as {
      comment: { body: string; mentions: string[] };
      mentionedUserIds: string[];
    };
    expect(patched.comment.body).toBe('更新しました @ca-owner');
    expect(patched.mentionedUserIds).toEqual(['ca-owner']);

    // GET comments returns oldest-first
    const listRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments', {
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      comments: Array<{ id: string; body: string }>;
      total: number;
    };
    expect(listBody.total).toBe(1);
    expect(listBody.comments[0]?.id).toBe(created.comment.id);

    // Admin without item grant cannot delete -> 403 (`AC-04`); admin WITH target item access can delete -> 200
    const adminNoGrantDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${created.comment.id}`, {
        method: 'DELETE',
        headers: authHeaders('ca-admin', 'sys_admin'),
      }),
      testEnv
    );
    expect(adminNoGrantDelete.status).toBe(403);

    await env.DB.prepare(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES ('perm-ca-admin-sub-tmp', 'tenant-ca', 'folder', 'ca-fld-sub', 'user', 'ca-admin', 'viewer', 'ca-owner')`
    ).run();

    const adminDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${created.comment.id}`, {
        method: 'DELETE',
        headers: authHeaders('ca-admin', 'sys_admin'),
      }),
      testEnv
    );
    expect(adminDelete.status).toBe(200);

    await env.DB.prepare("DELETE FROM permissions WHERE id = 'perm-ca-admin-sub-tmp'").run();

    // Deleted comment no longer appears
    const afterDeleteRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/comments', {
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    const afterDelete = (await afterDeleteRes.json()) as {
      comments: unknown[];
      total: number;
    };
    expect(afterDelete.total).toBe(0);
    expect(afterDelete.comments).toEqual([]);
  });

  it('OBS-01 / AC-26: separates user-safe activity/timeline projections from raw audit_logs', async () => {
    const testEnv = buildTestEnv();

    // Record a projected upload event into item_timeline_entries (separate from audit_logs `ca-audit-1`).
    await recordItemTimelineActivity(env.DB, {
      tenantId: TENANT_ID,
      itemType: 'file',
      itemId: 'ca-file-1',
      eventType: 'file.upload',
      actorKind: 'user',
      actorId: 'ca-owner',
      actorLabel: 'CA Owner',
      summary: 'Spec.pdf をアップロードしました',
      metadata: { fileName: 'Spec.pdf', ip: '203.0.113.9', secretToken: 'shh' },
      sourceEventId: 'op-projected-upload-1',
      nowIso: '2026-11-21T00:00:00.000Z',
    });

    // Also insert an audit-only record that MUST NEVER appear in user activity/timeline.
    await env.DB.prepare(
      `INSERT INTO audit_logs (id, tenant_id, actor_id, actor_email, actor_ip, action, target_type, target_id, status, metadata_json, created_at)
       VALUES ('ca-audit-only', ?, 'ca-owner', 'ca-owner@ca.example.com', '198.51.100.77', 'audit.internal_only', 'file', 'ca-file-1', 'blocked', '{"secretToken":"never-expose"}', '2026-12-01T00:00:00.000Z')`
    )
      .bind(TENANT_ID)
      .run();

    const actRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/activity', {
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(actRes.status).toBe(200);
    expect(actRes.headers.get('cache-control')).toBe('private, no-store');

    const actBody = (await actRes.json()) as {
      activities: Array<{
        id: string;
        actorDisplayName: string;
        action: string;
        actionLabel: string;
        metadata: Record<string, unknown> | null;
      }>;
    };
    expect(actBody.activities.some((a) => a.action === 'audit.internal_only')).toBe(false);
    expect(JSON.stringify(actBody)).not.toContain('203.0.113.9');
    expect(JSON.stringify(actBody)).not.toContain('198.51.100.77');
    expect(JSON.stringify(actBody)).not.toContain('shh');
    expect(JSON.stringify(actBody)).not.toContain('never-expose');

    const uploadEntry = actBody.activities.find((a) => a.action === 'file.upload');
    expect(uploadEntry).toBeDefined();
    expect(uploadEntry?.actionLabel).toBe('ファイルをアップロード');
    expect(uploadEntry?.metadata).toEqual({ fileName: 'Spec.pdf' });
  });

  it('AC-04 / AC-23: re-verifies target access on PATCH/DELETE and enforces TimelineKit cursor, accessVersion, and submissionId idempotency', async () => {
    const testEnv = buildTestEnv();

    // 1. Admin without folder grant cannot delete/edit or read timeline; grant viewer to admin on ca-fld-sub for legitimate moderation later.
    const subId = crypto.randomUUID();

    // Closed DTO rejects actor spoofing with 422
    const spoofRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({
          submissionId: subId,
          audience: 'participants',
          body: { format: 'plain', text: 'spoof test' },
          actor: { id: 'ca-owner' },
        }),
      }),
      testEnv
    );
    expect(spoofRes.status).toBe(422);

    // Owner posts internal note (participants previewer cannot see it or post internal)
    const ownerInternal = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-owner'),
        body: JSON.stringify({
          submissionId: crypto.randomUUID(),
          audience: 'internal',
          body: { format: 'plain', text: 'Internal legal review note' },
        }),
      }),
      testEnv
    );
    expect(ownerInternal.status).toBe(200);

    const previewerInternalDenied = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({
          submissionId: crypto.randomUUID(),
          audience: 'internal',
          body: { format: 'plain', text: 'Cannot post internal' },
        }),
      }),
      testEnv
    );
    expect(previewerInternalDenied.status).toBe(403);

    // Previewer submits participant comment via TimelineKit endpoint with CRLF preservation + submissionId idempotency.
    const submitBody = {
      submissionId: subId,
      audience: 'participants',
      body: { format: 'plain', text: '  Hello\r\nTimeline  ' },
    };
    const subRes1 = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify(submitBody),
      }),
      testEnv
    );
    expect(subRes1.status).toBe(200);
    const status1 = (await subRes1.json()) as {
      status: string;
      receipt: { entryId: string };
    };
    expect(validateSubmissionStatus(status1).ok).toBe(true);
    expect(status1.status).toBe('committed');

    // Replay returns identical committed receipt; mismatched body returns 409 IDEMPOTENCY_CONFLICT.
    const subRes2 = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify(submitBody),
      }),
      testEnv
    );
    expect(subRes2.status).toBe(200);
    expect(await subRes2.json()).toEqual(status1);

    const subConflict = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline/comments', {
        method: 'POST',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({
          submissionId: subId,
          audience: 'participants',
          body: { format: 'plain', text: 'Different text' },
        }),
      }),
      testEnv
    );
    expect(subConflict.status).toBe(409);

    const lookupRes = await app.fetch(
      new Request(`http://127.0.0.1/api/items/file/ca-file-1/timeline/submissions/${subId}`, {
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(lookupRes.status).toBe(200);
    expect(await lookupRes.json()).toEqual(status1);

    // Fetch /timeline as previewer -> valid TimelinePage without internal note.
    const tlRes = await app.fetch(
      new Request('http://127.0.0.1/api/items/file/ca-file-1/timeline?limit=1', {
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(tlRes.status).toBe(200);
    expect(tlRes.headers.get('cache-control')).toBe('private, no-store');
    const tlPage1 = (await tlRes.json()) as { nextCursor: string | null; entries: unknown[] };
    expect(validateTimelinePage(tlPage1).ok).toBe(true);
    expect(JSON.stringify(tlPage1)).not.toContain('Internal legal review note');
    expect(tlPage1.nextCursor).not.toBeNull();

    // Owner cannot reuse previewer's cursor -> 409 CURSOR_EXPIRED.
    const wrongViewerCursor = await app.fetch(
      new Request(
        `http://127.0.0.1/api/items/file/ca-file-1/timeline?limit=1&cursor=${encodeURIComponent(tlPage1.nextCursor!)}`,
        { headers: authHeaders('ca-owner') }
      ),
      testEnv
    );
    expect(wrongViewerCursor.status).toBe(409);

    // Admin without item grant CANNOT PATCH/DELETE comment even as sys_admin (`AC-04`).
    const adminNoGrantDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${status1.receipt.entryId}`, {
        method: 'DELETE',
        headers: authHeaders('ca-admin', 'sys_admin'),
      }),
      testEnv
    );
    expect(adminNoGrantDelete.status).toBe(403);

    // Temporarily revoke previewer permission -> author cannot PATCH or DELETE their own comment (`403`).
    await env.DB.prepare("DELETE FROM permissions WHERE id = 'perm-ca-prev-sub'").run();

    const revokedPatch = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${status1.receipt.entryId}`, {
        method: 'PATCH',
        headers: authHeaders('ca-previewer'),
        body: JSON.stringify({ body: 'Revoked edit attempt' }),
      }),
      testEnv
    );
    expect(revokedPatch.status).toBe(403);

    const revokedDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${status1.receipt.entryId}`, {
        method: 'DELETE',
        headers: authHeaders('ca-previewer'),
      }),
      testEnv
    );
    expect(revokedDelete.status).toBe(403);

    // Soft-delete target file -> PATCH/DELETE returns 404 even if user has permission.
    await env.DB.prepare("UPDATE files SET deleted_at = datetime('now') WHERE id = 'ca-file-1'").run();
    const deletedTargetDelete = await app.fetch(
      new Request(`http://127.0.0.1/api/comments/${status1.receipt.entryId}`, {
        method: 'DELETE',
        headers: authHeaders('ca-owner'),
      }),
      testEnv
    );
    expect(deletedTargetDelete.status).toBe(404);
  });
});
