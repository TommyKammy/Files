import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createFolder } from '../../src/repositories/folder-repository.js';
import {
  revokePermissionById,
  updatePermissionById,
} from '../../src/repositories/permission-repository.js';
import { createFsSyncObjectStore, type SyncObjectStore } from '../../src/repositories/sync-object-store.js';
import { canonicalIdempotencyPayloadHash } from '../../src/security/idempotency.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app_share_idem_test';
const APP_PASSWORD = `app_${crypto.randomBytes(12).toString('hex')}`;
const APP_ORIGIN = 'http://127.0.0.1:3000';

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Issue #63 (C-07b): sharing endpoints mandatory Idempotency-Key, replay safety, and live authz re-verification',
  () => {
    let adminPool: Pool;
    let dbHandle: OltpDbHandle;
    let tmpDir: string;
    let objectStore: SyncObjectStore;

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
      dbHandle = createOltpDb(buildRoleUrl(ADMIN_URL!, APP_ROLE, APP_PASSWORD), { max: 12 });
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'files-c07b-'));
      objectStore = createFsSyncObjectStore(tmpDir);
    });

    afterAll(async () => {
      await dbHandle?.close();
      await adminPool?.end();
      if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    async function createFixture() {
      const tenantId = `tenant-c07b-${crypto.randomUUID().slice(0, 8)}`;
      const ownerId = crypto.randomUUID();
      const coOwnerId = crypto.randomUUID();
      const memberId = crypto.randomUUID();
      const guestId = crypto.randomUUID();
      const viewerId = crypto.randomUUID();
      const adminId = crypto.randomUUID();
      const stateCookieKey = crypto.randomBytes(32).toString('hex');

      await withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'Share Idempotency Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('tenant_policies')
          .values({
            tenant_id: tenantId,
            version: '1',
            external_share_expiry_mode: 'required',
            external_share_max_expiry_days: 90,
          })
          .execute();
        await tx
          .insertInto('users')
          .values([
            {
              id: adminId,
              tenant_id: tenantId,
              email: 'admin@c07b.test',
              display_name: 'Admin',
              role: 'sys_admin',
              user_type: 'member',
              status: 'active',
            },
            {
              id: ownerId,
              tenant_id: tenantId,
              email: 'owner@c07b.test',
              display_name: 'Owner',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: coOwnerId,
              tenant_id: tenantId,
              email: 'coowner@c07b.test',
              display_name: 'CoOwner',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: memberId,
              tenant_id: tenantId,
              email: 'member@c07b.test',
              display_name: 'Member',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: viewerId,
              tenant_id: tenantId,
              email: 'viewer@c07b.test',
              display_name: 'Viewer',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
            {
              id: guestId,
              tenant_id: tenantId,
              email: 'guest@partner.test',
              display_name: 'Guest',
              role: 'member',
              user_type: 'member',
              status: 'active',
            },
          ])
          .execute();
      });

      const app = createOltpApp({
        db: dbHandle.db,
        allowDevAuth: true,
        devAuthTenantId: tenantId,
        syncObjectStore: objectStore,
        oidc: {
          appOrigin: APP_ORIGIN,
          stateCookieKey: Buffer.from(stateCookieKey, 'hex').toString('base64'),
          allowInsecureLocalCookies: true,
          providers: [],
        },
      });

      const loginCookie = async (userId: string): Promise<string> => {
        const res = await app.request(`${APP_ORIGIN}/auth/dev-login`, {
          method: 'POST',
          headers: { Origin: APP_ORIGIN, 'Content-Type': 'application/json' },
          body: JSON.stringify({ userId }),
        });
        expect(res.status).toBe(200);
        const setCookie = res.headers.get('set-cookie') ?? '';
        const match = setCookie.match(/files_session_local=([^;]+)/);
        expect(match?.[1]).toBeTruthy();
        return `files_session_local=${match![1]}`;
      };

      const { folderId, fileId, shareGrantId } = await withTenantTransaction(
        dbHandle.db,
        tenantId,
        async (tx) => {
          const folder = await createFolder(tx, {
            tenantId,
            actorId: ownerId,
            actorEmail: 'owner@c07b.test',
            parentId: null,
            name: 'SharedRoot',
            classification: 'internal',
          });
          const fId = crypto.randomUUID();
          await tx
            .insertInto('files')
            .values({
              id: fId,
              tenant_id: tenantId,
              folder_id: folder.folderId,
              name: 'contract.txt',
              mime_type: 'text/plain',
              size_bytes: '12',
              classification: 'internal',
              version: '1',
              current_version_id: crypto.randomUUID(),
              upload_state: 'active',
              created_by: ownerId,
              updated_by: ownerId,
            })
            .execute();
          const grantId = crypto.randomUUID();
          await tx
            .insertInto('file_share_grants')
            .values({
              id: grantId,
              tenant_id: tenantId,
              operation_id: crypto.randomUUID(),
              file_id: fId,
              scope: 'external_partner',
              granted_by: ownerId,
              expires_at: new Date(Date.now() + 7 * 86_400_000),
            })
            .execute();
          return { folderId: folder.folderId, fileId: fId, shareGrantId: grantId };
        }
      );

      const cookies = {
        admin: await loginCookie(adminId),
        owner: await loginCookie(ownerId),
        coOwner: await loginCookie(coOwnerId),
        member: await loginCookie(memberId),
        viewer: await loginCookie(viewerId),
        guest: await loginCookie(guestId),
      };

      await withTenantTransaction(dbHandle.db, tenantId, (tx) =>
        tx
          .updateTable('users')
          .set({ user_type: 'guest' })
          .where('tenant_id', '=', tenantId)
          .where('id', '=', guestId)
          .execute()
      );

      const webHeaders = (cookie: string, idempotencyKey?: string, corr?: string) => ({
        Cookie: cookie,
        Origin: APP_ORIGIN,
        'Content-Type': 'application/json',
        ...(idempotencyKey !== undefined ? { 'Idempotency-Key': idempotencyKey } : {}),
        ...(corr ? { 'X-Request-Id': corr } : {}),
      });

      const countEvents = async (opts?: { action?: string; syncAction?: string; targetId?: string }) =>
        withTenantTransaction(dbHandle.db, tenantId, async (tx) => {
          let aq = tx
            .selectFrom('audit_logs')
            .select((eb) => eb.fn.countAll<string>().as('cnt'))
            .where('tenant_id', '=', tenantId)
            .where('status', '=', 'allowed');
          if (opts?.action) aq = aq.where('action', '=', opts.action);
          if (opts?.targetId) aq = aq.where('target_id', '=', opts.targetId);
          const audits = Number((await aq.executeTakeFirstOrThrow()).cnt);

          let oq = tx
            .selectFrom('outbox_events')
            .select((eb) => eb.fn.countAll<string>().as('cnt'))
            .where('tenant_id', '=', tenantId)
            .where('sink', '=', 'retraced');
          if (opts?.action) oq = oq.where('event_type', '=', opts.action);
          const outbox = Number((await oq.executeTakeFirstOrThrow()).cnt);

          let sq = tx
            .selectFrom('sync_changes')
            .select((eb) => eb.fn.countAll<string>().as('cnt'))
            .where('tenant_id', '=', tenantId);
          if (opts?.syncAction) sq = sq.where('action', '=', opts.syncAction);
          const sync = Number((await sq.executeTakeFirstOrThrow()).cnt);

          return { audits, outbox, sync };
        });

      return {
        app,
        tenantId,
        adminId,
        ownerId,
        coOwnerId,
        memberId,
        viewerId,
        guestId,
        folderId,
        fileId,
        shareGrantId,
        cookies,
        webHeaders,
        countEvents,
      };
    }

    it('deduplicates sequential and concurrent retries on POST / PATCH / DELETE /api/permissions and prevents revoked grant resurrection', async () => {
      const fx = await createFixture();
      const futureIso = new Date(Date.now() + 7 * 86_400_000).toISOString();

      // 1. Concurrent POST /api/permissions retry produces 1 permission, 1 audit, 1 outbox, 1 sync change.
      const kGrant1 = `k-grant-${crypto.randomUUID()}`;
      const grantBody = JSON.stringify({
        targetType: 'folder',
        targetId: fx.folderId,
        granteeType: 'user',
        granteeId: fx.guestId,
        role: 'viewer',
        expiresAt: futureIso,
        expectedVersion: 0,
      });
      const [g1, g2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/permissions`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kGrant1),
          body: grantBody,
        }),
        fx.app.request(`${APP_ORIGIN}/api/permissions`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kGrant1),
          body: grantBody,
        }),
      ]);
      expect(g1.status).toBe(201);
      expect(g2.status).toBe(201);
      const g1Replayed = g1.headers.get('idempotency-replayed') === 'true';
      const g2Replayed = g2.headers.get('idempotency-replayed') === 'true';
      expect([g1Replayed, g2Replayed].filter(Boolean)).toHaveLength(1);
      const g1Json = (await g1.json()) as Record<string, unknown> & { id: string; version: number };
      const g2Json = (await g2.json()) as Record<string, unknown> & { id: string; version: number };
      const gOrig = g1Replayed ? g2Json : g1Json;
      const gReplay = g1Replayed ? g1Json : g2Json;
      expect(gOrig).not.toHaveProperty('replayed');
      expect(gReplay).toEqual({
        ...gOrig,
        replayed: true,
        currentState: 'active',
      });
      expect(await fx.countEvents({ action: 'permission.granted', syncAction: 'permission.grant' })).toEqual({
        audits: 1,
        outbox: 1,
        sync: 1,
      });

      // Guest can read the file now.
      expect(
        (await fx.app.request(`${APP_ORIGIN}/api/files/${fx.fileId}`, { headers: { Cookie: fx.cookies.guest } }))
          .status
      ).toBe(200);

      // 2. Concurrent PATCH /api/permissions/:id retry produces 1 update, 1 audit, 1 outbox, 1 sync change.
      const kPatch1 = `k-patch-${crypto.randomUUID()}`;
      const futureIso2 = new Date(Date.now() + 14 * 86_400_000).toISOString();
      const patchBody = JSON.stringify({
        role: 'editor',
        expiresAt: futureIso2,
        expectedVersion: 1,
      });
      const [p1, p2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/permissions/${g1Json.id}`, {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.owner, kPatch1),
          body: patchBody,
        }),
        fx.app.request(`${APP_ORIGIN}/api/permissions/${g1Json.id}`, {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.owner, kPatch1),
          body: patchBody,
        }),
      ]);
      expect(p1.status).toBe(200);
      expect(p2.status).toBe(200);
      const p1Replayed = p1.headers.get('idempotency-replayed') === 'true';
      const p2Replayed = p2.headers.get('idempotency-replayed') === 'true';
      expect([p1Replayed, p2Replayed].filter(Boolean)).toHaveLength(1);
      const p1Json = (await p1.json()) as Record<string, unknown>;
      const p2Json = (await p2.json()) as Record<string, unknown>;
      const pOrig = p1Replayed ? p2Json : p1Json;
      const pReplay = p1Replayed ? p1Json : p2Json;
      expect(pOrig).not.toHaveProperty('replayed');
      expect(pReplay).toEqual({
        ...pOrig,
        replayed: true,
        currentState: 'active',
      });
      expect(await fx.countEvents({ action: 'permission.updated' })).toEqual({
        audits: 1,
        outbox: 1,
        sync: 3, // 1 folder.create + 1 grant + 1 patch
      });

      // 2b. P2-02: replaying initial POST (viewer v1) after PATCH (editor v2) returns live active state (v2, editor).
      const activeGrantReplay = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kGrant1),
        body: grantBody,
      });
      expect(activeGrantReplay.status).toBe(201);
      expect(activeGrantReplay.headers.get('idempotency-replayed')).toBe('true');
      expect(await activeGrantReplay.json()).toEqual({
        ok: true,
        replayed: true,
        currentState: 'active',
        id: g1Json.id,
        version: 2,
        permission: expect.objectContaining({
          id: g1Json.id,
          role: 'editor',
          version: 2,
        }),
      });

      // 3. Concurrent DELETE /api/permissions/:id retry produces 1 revoke, 1 audit, 1 outbox, 1 sync change.
      const kRevoke1 = `k-revoke-${crypto.randomUUID()}`;
      const [d1, d2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/permissions/${g1Json.id}?expectedVersion=2`, {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner, kRevoke1),
        }),
        fx.app.request(`${APP_ORIGIN}/api/permissions/${g1Json.id}?expectedVersion=2`, {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner, kRevoke1),
        }),
      ]);
      expect(d1.status).toBe(200);
      expect(d2.status).toBe(200);
      expect(
        [d1.headers.get('idempotency-replayed'), d2.headers.get('idempotency-replayed')].filter(
          (v) => v === 'true'
        )
      ).toHaveLength(1);
      expect(await fx.countEvents({ action: 'permission.revoked' })).toMatchObject({
        audits: 1,
        outbox: 1,
      });

      // 4. AC #2: delayed replay of initial grant (kGrant1) after revoke MUST NOT restore permission!
      // P2-02: deleted replay returns 200 with currentState: 'deleted', version: null, permission: null.
      const staleGrantReplay = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kGrant1),
        body: grantBody,
      });
      expect(staleGrantReplay.status).toBe(200);
      expect(staleGrantReplay.headers.get('idempotency-replayed')).toBe('true');
      expect(await staleGrantReplay.json()).toEqual({
        ok: true,
        replayed: true,
        currentState: 'deleted',
        id: g1Json.id,
        version: null,
        permission: null,
      });

      // Delayed replay of PATCH (kPatch1) after revoke also MUST NOT restore permission or emit records.
      const stalePatchReplay = await fx.app.request(`${APP_ORIGIN}/api/permissions/${g1Json.id}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.owner, kPatch1),
        body: patchBody,
      });
      expect(stalePatchReplay.status).toBe(200);
      expect(stalePatchReplay.headers.get('idempotency-replayed')).toBe('true');
      expect(await stalePatchReplay.json()).toEqual({
        ok: true,
        replayed: true,
        currentState: 'deleted',
        id: g1Json.id,
        version: null,
        permission: null,
      });

      // Verify permission row is still gone and guest still denied.
      const guestPermRows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .selectFrom('permissions')
          .select('id')
          .where('tenant_id', '=', fx.tenantId)
          .where('target_id', '=', fx.folderId)
          .where('grantee_id', '=', fx.guestId)
          .execute()
      );
      expect(guestPermRows).toHaveLength(0);
      expect(
        (await fx.app.request(`${APP_ORIGIN}/api/files/${fx.fileId}`, { headers: { Cookie: fx.cookies.guest } }))
          .status
      ).toBe(404);
      expect(await fx.countEvents({ action: 'permission.granted' })).toMatchObject({
        audits: 1,
        outbox: 1,
      });
      expect(await fx.countEvents({ action: 'permission.updated' })).toMatchObject({
        audits: 1,
        outbox: 1,
      });

      const syncCountAfterReplay = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) =>
        Number(
          (
            await tx
              .selectFrom('sync_changes')
              .select((eb) => eb.fn.countAll<string>().as('cnt'))
              .where('tenant_id', '=', fx.tenantId)
              .where('entity_id', '=', g1Json.id)
              .executeTakeFirstOrThrow()
          ).cnt
        )
      );
      expect(syncCountAfterReplay).toBe(3); // 1 grant + 1 patch + 1 revoke; zero duplicates from stale replays

      // 5. AC #3: genuine new share with a fresh key after revoke succeeds normally.
      const kGrantNew = `k-grant-new-${crypto.randomUUID()}`;
      const reGrant = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kGrantNew),
        body: grantBody,
      });
      expect(reGrant.status).toBe(201);
      expect(reGrant.headers.get('idempotency-replayed')).toBeNull();
      const reGrantJson = (await reGrant.json()) as { id: string };
      expect(reGrantJson.id).not.toBe(g1Json.id);
      expect(
        (await fx.app.request(`${APP_ORIGIN}/api/files/${fx.fileId}`, { headers: { Cookie: fx.cookies.guest } }))
          .status
      ).toBe(200);
      expect(await fx.countEvents({ action: 'permission.granted' })).toMatchObject({
        audits: 2,
        outbox: 2,
      });

      // 6. Same key with body idempotencyKey works identically and header/body mismatch fails 400.
      const bodyKey = `k-body-${crypto.randomUUID()}`;
      const bodyGrant = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
          idempotencyKey: bodyKey,
        }),
      });
      expect(bodyGrant.status).toBe(201);
      const bodyGrantId = ((await bodyGrant.json()) as { id: string }).id;
      const bodyReplay = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, bodyKey),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
          idempotencyKey: bodyKey,
        }),
      });
      expect(bodyReplay.status).toBe(201);
      expect(bodyReplay.headers.get('idempotency-replayed')).toBe('true');

      const mismatchRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, 'hdr-key-1'),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
          idempotencyKey: 'body-key-2',
        }),
      });
      expect(mismatchRes.status).toBe(400);
      expect(((await mismatchRes.json()) as { code: string }).code).toBe('INVALID_REQUEST');

      // DELETE accepts body idempotencyKey too.
      const kDelBody = `k-del-body-${crypto.randomUUID()}`;
      const delBodyRes = await fx.app.request(`${APP_ORIGIN}/api/permissions/${bodyGrantId}`, {
        method: 'DELETE',
        headers: fx.webHeaders(fx.cookies.owner),
        body: JSON.stringify({ expectedVersion: 1, idempotencyKey: kDelBody }),
      });
      expect(delBodyRes.status).toBe(200);
      const delBodyReplay = await fx.app.request(`${APP_ORIGIN}/api/permissions/${bodyGrantId}`, {
        method: 'DELETE',
        headers: fx.webHeaders(fx.cookies.owner, kDelBody),
        body: JSON.stringify({ expectedVersion: 1, idempotencyKey: kDelBody }),
      });
      expect(delBodyReplay.status).toBe(200);
      expect(delBodyReplay.headers.get('idempotency-replayed')).toBe('true');
    });

    it('deduplicates concurrent retries on both share-grant revoke endpoints and rejects conflicting key reuse', async () => {
      const fx = await createFixture();

      // Create a second share grant for /v1/oltp/governance/share-grants/:grantId/revoke.
      const grant2Id = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values({
            id: grant2Id,
            tenant_id: fx.tenantId,
            operation_id: crypto.randomUUID(),
            file_id: fx.fileId,
            scope: 'external_partner',
            granted_by: fx.ownerId,
            expires_at: new Date(Date.now() + 7 * 86_400_000),
          })
          .execute()
      );

      // Web BFF share grant revoke concurrent retry
      const kWebSg = `k-websg-${crypto.randomUUID()}`;
      const [w1, w2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        }),
        fx.app.request(`${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        }),
      ]);
      expect(w1.status).toBe(200);
      expect(w2.status).toBe(200);
      expect(await w2.json()).toEqual(await w1.json());
      expect(
        [w1.headers.get('idempotency-replayed'), w2.headers.get('idempotency-replayed')].filter(
          (v) => v === 'true'
        )
      ).toHaveLength(1);

      // Same grant with different key returns 409 SHARE_GRANT_ALREADY_REVOKED
      const alreadyRevoked = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, `k-websg-other-${crypto.randomUUID()}`),
        }
      );
      expect(alreadyRevoked.status).toBe(409);
      expect(((await alreadyRevoked.json()) as { code: string }).code).toBe(
        'SHARE_GRANT_ALREADY_REVOKED'
      );

      // OLTP governance share grant revoke concurrent retry
      const kOltpSg = `k-oltpsg-${crypto.randomUUID()}`;
      const [o1, o2] = await Promise.all([
        fx.app.request(`${APP_ORIGIN}/v1/oltp/governance/share-grants/${grant2Id}/revoke`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kOltpSg),
        }),
        fx.app.request(`${APP_ORIGIN}/v1/oltp/governance/share-grants/${grant2Id}/revoke`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kOltpSg),
        }),
      ]);
      expect(o1.status).toBe(200);
      expect(o2.status).toBe(200);
      expect(await o2.json()).toEqual(await o1.json());
      expect(
        [o1.headers.get('idempotency-replayed'), o2.headers.get('idempotency-replayed')].filter(
          (v) => v === 'true'
        )
      ).toHaveLength(1);

      expect(await fx.countEvents({ action: 'share_grant.revoked' })).toMatchObject({
        audits: 2,
        outbox: 2,
      });

      // P2-04: sequential replay on both routes returns 200 + Idempotency-Replayed: true.
      const seqWebReplay = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        }
      );
      expect(seqWebReplay.status).toBe(200);
      expect(seqWebReplay.headers.get('idempotency-replayed')).toBe('true');

      const seqOltpReplay = await fx.app.request(
        `${APP_ORIGIN}/v1/oltp/governance/share-grants/${grant2Id}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kOltpSg),
        }
      );
      expect(seqOltpReplay.status).toBe(200);
      expect(seqOltpReplay.headers.get('idempotency-replayed')).toBe('true');

      // P2-04: per-grant sync_changes = 1, audits = 1, outbox = 1.
      for (const gid of [fx.shareGrantId, grant2Id]) {
        const stats = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
          const syncRows = await tx
            .selectFrom('sync_changes')
            .select('seq')
            .where('tenant_id', '=', fx.tenantId)
            .where('action', '=', 'share_grant.revoke')
            .execute();
          const matchingSync = syncRows.length;
          const allSync = await tx
            .selectFrom('sync_changes')
            .select(['seq', 'payload_json'])
            .where('tenant_id', '=', fx.tenantId)
            .where('action', '=', 'share_grant.revoke')
            .execute();
          const grantSync = allSync.filter(
            (r) => (r.payload_json as { grantId?: string }).grantId === gid
          );
          const allAudits = await tx
            .selectFrom('audit_logs')
            .select(['id', 'metadata_json'])
            .where('tenant_id', '=', fx.tenantId)
            .where('action', '=', 'share_grant.revoked')
            .execute();
          const grantAudits = allAudits.filter(
            (r) => (r.metadata_json as { grantId?: string }).grantId === gid
          );
          const allOutbox = await tx
            .selectFrom('outbox_events')
            .select(['id', 'payload_json'])
            .where('tenant_id', '=', fx.tenantId)
            .where('event_type', '=', 'share_grant.revoked')
            .execute();
          const grantOutbox = allOutbox.filter(
            (r) => (r.payload_json as { grantId?: string }).grantId === gid
          );
          return {
            matchingSync,
            sync: grantSync.length,
            audits: grantAudits.length,
            outbox: grantOutbox.length,
          };
        });
        expect(stats).toEqual({ matchingSync: 2, sync: 1, audits: 1, outbox: 1 });
      }

      // P2-04: soft-deleted file share-grant replay -> non-admin 404, admin exception 200.
      const grant3Id = crypto.randomUUID();
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .insertInto('file_share_grants')
          .values({
            id: grant3Id,
            tenant_id: fx.tenantId,
            operation_id: crypto.randomUUID(),
            file_id: fx.fileId,
            scope: 'external_partner',
            granted_by: fx.adminId,
            expires_at: new Date(Date.now() + 7 * 86_400_000),
          })
          .execute()
      );
      const kAdminSg = `k-admin-sg-${crypto.randomUUID()}`;
      const adminSgRes = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${grant3Id}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.admin, kAdminSg),
        }
      );
      expect(adminSgRes.status).toBe(200);
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('files')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.fileId)
          .execute()
      );
      const nonAdminDeletedSg = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        }
      );
      expect(nonAdminDeletedSg.status).toBe(404);
      const adminDeletedSg = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${grant3Id}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.admin, kAdminSg),
        }
      );
      expect(adminDeletedSg.status).toBe(200);
      expect(adminDeletedSg.headers.get('idempotency-replayed')).toBe('true');
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('files')
          .set({ deleted_at: null })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.fileId)
          .execute()
      );

      // Conflicting key reuse: different grantId -> 409 IDEMPOTENCY_CONFLICT
      const conflictGrant = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${grant2Id}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        }
      );
      expect(conflictGrant.status).toBe(409);
      expect(((await conflictGrant.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      // Conflicting key reuse: different actor -> 409 IDEMPOTENCY_CONFLICT
      const otherActor = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.admin, kWebSg),
        }
      );
      expect(otherActor.status).toBe(409);
      expect(((await otherActor.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      // Conflicting key reuse: different action (grant using share_grant.revoke key) -> 409 IDEMPOTENCY_CONFLICT
      const crossAction = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kWebSg),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
        }),
      });
      expect(crossAction.status).toBe(409);
      expect(((await crossAction.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      // Missing key on authorized call -> 400 IDEMPOTENCY_KEY_REQUIRED (all 5 routes)
      const permForMissing = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, `k-setup-${crypto.randomUUID()}`),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
        }),
      });
      expect(permForMissing.status).toBe(201);
      const permId = ((await permForMissing.json()) as { id: string }).id;

      const missingPost = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.viewerId,
          role: 'viewer',
        }),
      });
      expect(missingPost.status).toBe(400);
      expect(((await missingPost.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      const missingPatch = await fx.app.request(`${APP_ORIGIN}/api/permissions/${permId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.owner),
        body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
      });
      expect(missingPatch.status).toBe(400);
      expect(((await missingPatch.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      const missingDel = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${permId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner),
        }
      );
      expect(missingDel.status).toBe(400);
      expect(((await missingDel.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      const missingWebSg = await fx.app.request(
        `${APP_ORIGIN}/api/share-grants/${fx.shareGrantId}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner),
        }
      );
      expect(missingWebSg.status).toBe(400);
      expect(((await missingWebSg.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      const missingOltpSg = await fx.app.request(
        `${APP_ORIGIN}/v1/oltp/governance/share-grants/${grant2Id}/revoke`,
        {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner),
        }
      );
      expect(missingOltpSg.status).toBe(400);
      expect(((await missingOltpSg.json()) as { code: string }).code).toBe('IDEMPOTENCY_KEY_REQUIRED');

      // Unauthorized call with missing key still returns 403/404 and records C-06c denial audit
      const unauthNoKey = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.member, undefined, 'c07b-unauth-nokey'),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.viewerId,
          role: 'viewer',
        }),
      });
      expect([403, 404]).toContain(unauthNoKey.status);
      const denialAudits = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select('action')
          .where('tenant_id', '=', fx.tenantId)
          .where('correlation_id', '=', 'c07b-unauth-nokey')
          .execute()
      );
      expect(denialAudits).toHaveLength(1);
      expect(denialAudits[0]!.action).toBe('permission.share_denied');
    });

    it('re-verifies live actor status, permission.manage, owner privilege, and trashed manage rights on replay', async () => {
      const fx = await createFixture();

      // Grant coOwnerId = owner initially so coOwner can perform owner grant/update/revoke,
      // and give memberId = viewer so member can trigger permission.manage denial on replay.
      const kSetupCo = `k-setup-co-${crypto.randomUUID()}`;
      const coPermRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kSetupCo),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.coOwnerId,
          role: 'owner',
          expectedVersion: 0,
        }),
      });
      expect(coPermRes.status).toBe(201);
      const coPermId = ((await coPermRes.json()) as { id: string }).id;

      // coOwner grants viewerId = owner (records wasOwnerChange: true).
      const kCoGrantOwner = `k-co-grant-owner-${crypto.randomUUID()}`;
      const coGrantOwnerBody = JSON.stringify({
        targetType: 'folder',
        targetId: fx.folderId,
        granteeType: 'user',
        granteeId: fx.viewerId,
        role: 'owner',
        expectedVersion: 0,
      });
      const coGrantOwnerRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kCoGrantOwner),
        body: coGrantOwnerBody,
      });
      expect(coGrantOwnerRes.status).toBe(201);
      const viewerOwnerPermId = ((await coGrantOwnerRes.json()) as { id: string }).id;

      // coOwner updates viewerOwnerPermId (expiresAt = null -> owner change) with kCoPatchOwner.
      const kCoPatchOwner = `k-co-patch-owner-${crypto.randomUUID()}`;
      const coPatchOwnerBody = JSON.stringify({
        role: 'editor',
        expectedVersion: 1,
      });
      const coPatchOwnerRes = await fx.app.request(`${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
        body: coPatchOwnerBody,
      });
      expect(coPatchOwnerRes.status).toBe(200);

      // coOwner creates member = owner on fx.fileId, demotes via POST (sets wasOwnerChange: true while requestedRole: 'editor')
      // to kill grantOrUpdatePermission replay.wasOwnerChange guard (L991).
      const fileOwnerSetupRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, `k-file-owner-setup-${crypto.randomUUID()}`),
        body: JSON.stringify({
          targetType: 'file',
          targetId: fx.fileId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'owner',
          expectedVersion: 0,
        }),
      });
      expect(fileOwnerSetupRes.status).toBe(201);
      const fileOwnerPermId = ((await fileOwnerSetupRes.json()) as { id: string }).id;

      const kCoPostDemoteOwner = `k-co-post-demote-owner-${crypto.randomUUID()}`;
      const coPostDemoteOwnerBody = JSON.stringify({
        targetType: 'file',
        targetId: fx.fileId,
        granteeType: 'user',
        granteeId: fx.memberId,
        role: 'editor',
        expectedPermissionId: fileOwnerPermId,
        expectedVersion: 1,
      });
      const coPostDemoteOwnerRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kCoPostDemoteOwner),
        body: coPostDemoteOwnerBody,
      });
      expect(coPostDemoteOwnerRes.status).toBe(200);

      // Promote fileOwnerPermId back to owner (v3), demote via PATCH (v4, wasOwnerChange: true), then revoke it
      // so Branch B (!permPeek) PATCH replay guards (L1385, L1397) are exercised without affecting vo2PermId's owner revoke.
      const rePromoteRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${fileOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, `k-repromote-${crypto.randomUUID()}`),
          body: JSON.stringify({ role: 'owner', expectedVersion: 2 }),
        }
      );
      expect(rePromoteRes.status).toBe(200);
      const kCoPatchDeletedOwner = `k-co-patch-del-owner-${crypto.randomUUID()}`;
      const coPatchDeletedOwnerBody = JSON.stringify({
        role: 'editor',
        expectedVersion: 3,
      });
      const coPatchDeletedOwnerRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${fileOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchDeletedOwner),
          body: coPatchDeletedOwnerBody,
        }
      );
      expect(coPatchDeletedOwnerRes.status).toBe(200);
      const revokeFileOwnerRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${fileOwnerPermId}?expectedVersion=4`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, `k-revoke-file-owner-${crypto.randomUUID()}`),
        }
      );
      expect(revokeFileOwnerRes.status).toBe(200);

      // Owner grants memberId = editor (to verify PATCH/DELETE conflict and actor checks)
      const kMemberPerm = `k-member-perm-${crypto.randomUUID()}`;
      const memberGrantRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kMemberPerm),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
        }),
      });
      expect(memberGrantRes.status).toBe(201);
      const memberPermId = ((await memberGrantRes.json()) as { id: string }).id;

      // coOwner creates another owner perm for viewer then revokes it (tests revoke replay owner guard).
      const kViewerOwner2 = `k-vo2-${crypto.randomUUID()}`;
      const vo2Res = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kViewerOwner2),
        body: JSON.stringify({
          targetType: 'file',
          targetId: fx.fileId,
          granteeType: 'user',
          granteeId: fx.viewerId,
          role: 'owner',
          expectedVersion: 0,
        }),
      });
      expect(vo2Res.status).toBe(201);
      const vo2PermId = ((await vo2Res.json()) as { id: string }).id;
      const kCoRevokeOwner = `k-co-revoke-owner-${crypto.randomUUID()}`;
      const coRevokeOwnerRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${vo2PermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeOwner),
        }
      );
      expect(coRevokeOwnerRes.status).toBe(200);

      // coOwner revokes memberPermId (non-owner revoke replay test).
      const kCoRevokeMember = `k-co-revoke-member-${crypto.randomUUID()}`;
      const coRevokeMemberRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeMember),
        }
      );
      expect(coRevokeMemberRes.status).toBe(200);

      // Demote coOwner from owner -> co_owner: owner-only replays MUST now fail 403 FORBIDDEN!
      const demoteCo = await fx.app.request(`${APP_ORIGIN}/api/permissions/${coPermId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.owner, `k-demote-co-${crypto.randomUUID()}`),
        body: JSON.stringify({ role: 'co_owner', expectedVersion: 1 }),
      });
      expect(demoteCo.status).toBe(200);

      const replayGrantOwnerDenied = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kCoGrantOwner),
        body: coGrantOwnerBody,
      });
      expect(replayGrantOwnerDenied.status).toBe(403);
      expect(((await replayGrantOwnerDenied.json()) as { code: string }).code).toBe('FORBIDDEN');

      // L991: POST demoted owner->editor (requestedRole='editor', existing.role='editor', wasOwnerChange=true)
      const replayPostDemoteOwnerDenied = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kCoPostDemoteOwner),
        body: coPostDemoteOwnerBody,
      });
      expect(replayPostDemoteOwnerDenied.status).toBe(403);
      expect(((await replayPostDemoteOwnerDenied.json()) as { code: string }).code).toBe(
        'FORBIDDEN'
      );

      const replayPatchOwnerDenied = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
          body: coPatchOwnerBody,
        }
      );
      expect(replayPatchOwnerDenied.status).toBe(403);
      expect(((await replayPatchOwnerDenied.json()) as { code: string }).code).toBe('FORBIDDEN');

      // L1397: Branch B (!permPeek) PATCH replay with wasOwnerChange=true while caller is co_owner
      const replayPatchDeletedOwnerDenied = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${fileOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchDeletedOwner),
          body: coPatchDeletedOwnerBody,
        }
      );
      expect(replayPatchDeletedOwnerDenied.status).toBe(403);
      expect(((await replayPatchDeletedOwnerDenied.json()) as { code: string }).code).toBe(
        'FORBIDDEN'
      );

      const replayRevokeOwnerDenied = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${vo2PermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeOwner),
        }
      );
      expect(replayRevokeOwnerDenied.status).toBe(403);
      expect(((await replayRevokeOwnerDenied.json()) as { code: string }).code).toBe('FORBIDDEN');

      // Different actor reusing kCoPatchOwner or kCoRevokeMember -> 409 IDEMPOTENCY_CONFLICT
      const patchOtherActor = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.owner, kCoPatchOwner),
          body: coPatchOwnerBody,
        }
      );
      expect(patchOtherActor.status).toBe(409);
      expect(((await patchOtherActor.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      // On an already-deleted permission row, another actor reusing kCoRevokeMember MUST get 404 (P1-01: no key oracle).
      const revokeOtherActorDeleted = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner, kCoRevokeMember),
        }
      );
      expect(revokeOtherActorDeleted.status).toBe(404);

      // On an active permission row, an authorized different actor reusing kCoRevokeMember gets 409 IDEMPOTENCY_CONFLICT.
      const revokeOtherActorActive = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}?expectedVersion=2`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner, kCoRevokeMember),
        }
      );
      expect(revokeOtherActorActive.status).toBe(409);
      expect(((await revokeOtherActorActive.json()) as { code: string }).code).toBe(
        'IDEMPOTENCY_CONFLICT'
      );

      // Different payload reusing kCoPatchOwner or kCoRevokeMember -> 409 IDEMPOTENCY_CONFLICT
      const patchDiffPayload = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
          body: JSON.stringify({ role: 'viewer', expectedVersion: 1 }),
        }
      );
      expect(patchDiffPayload.status).toBe(409);
      expect(((await patchDiffPayload.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      const revokeDiffPayload = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=2`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeMember),
        }
      );
      expect(revokeDiffPayload.status).toBe(409);
      expect(((await revokeDiffPayload.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      // Demote coOwner -> viewer: PATCH and DELETE replays fail 403 MANAGE_PERMISSION_REQUIRED.
      const demoteCoViewer = await fx.app.request(`${APP_ORIGIN}/api/permissions/${coPermId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.owner, `k-demote-co-v-${crypto.randomUUID()}`),
        body: JSON.stringify({ role: 'viewer', expectedVersion: 2 }),
      });
      expect(demoteCoViewer.status).toBe(200);

      const patchDemotedViewer = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
          body: coPatchOwnerBody,
        }
      );
      expect(patchDemotedViewer.status).toBe(403);
      expect(((await patchDemotedViewer.json()) as { code: string }).code).toBe(
        'MANAGE_PERMISSION_REQUIRED'
      );

      // L1385: Branch B (!permPeek) PATCH replay after caller is demoted to viewer (lacks permission.manage)
      const patchDeletedDemotedViewer = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${fileOwnerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchDeletedOwner),
          body: coPatchDeletedOwnerBody,
        }
      );
      expect(patchDeletedDemotedViewer.status).toBe(403);
      expect(((await patchDeletedDemotedViewer.json()) as { code: string }).code).toBe(
        'MANAGE_PERMISSION_REQUIRED'
      );

      const delDemotedViewer = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeMember),
        }
      );
      expect(delDemotedViewer.status).toBe(403);
      expect(((await delDemotedViewer.json()) as { code: string }).code).toBe(
        'MANAGE_PERMISSION_REQUIRED'
      );

      // Re-grant coOwner = co_owner so we can test trashed folder revoke replay.
      const restoreCo = await fx.app.request(`${APP_ORIGIN}/api/permissions/${coPermId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.owner, `k-restore-co-${crypto.randomUUID()}`),
        body: JSON.stringify({ role: 'co_owner', expectedVersion: 3 }),
      });
      expect(restoreCo.status).toBe(200);

      // Soft-delete folder -> PATCH replay fails 404; DELETE replay succeeds for co_owner;
      // after revoking coOwner completely -> DELETE replay fails 404!
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.folderId)
          .execute()
      );
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`, {
            method: 'PATCH',
            headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
            body: coPatchOwnerBody,
          })
        ).status
      ).toBe(404);
      const trashedRevokeReplayOk = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeMember),
        }
      );
      expect(trashedRevokeReplayOk.status).toBe(200);
      expect(trashedRevokeReplayOk.headers.get('idempotency-replayed')).toBe('true');

      // Remove coOwner's permission row -> trashed DELETE replay now fails 404 AND records 1 hidden-404 blocked audit (P1-03).
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', coPermId)
          .execute()
      );
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`, {
            method: 'DELETE',
            headers: fx.webHeaders(
              fx.cookies.coOwner,
              kCoRevokeMember,
              'c07b-trashed-del-replay-denied'
            ),
          })
        ).status
      ).toBe(404);
      const trashedReplayDenials = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'target_id'])
          .where('tenant_id', '=', fx.tenantId)
          .where('correlation_id', '=', 'c07b-trashed-del-replay-denied')
          .execute()
      );
      expect(trashedReplayDenials).toHaveLength(1);
      expect(trashedReplayDenials[0]).toMatchObject({
        action: 'permission.delete_denied',
        status: 'blocked',
        target_id: memberPermId,
      });

      // Also verify suspended user cannot replay PATCH or DELETE (403 FORBIDDEN).
      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .updateTable('users')
          .set({ status: 'suspended' })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.coOwnerId)
          .execute()
      );
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${viewerOwnerPermId}`, {
            method: 'PATCH',
            headers: fx.webHeaders(fx.cookies.coOwner, kCoPatchOwner),
            body: coPatchOwnerBody,
          })
        ).status
      ).toBe(403);
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${memberPermId}?expectedVersion=1`, {
            method: 'DELETE',
            headers: fx.webHeaders(fx.cookies.coOwner, kCoRevokeMember),
          })
        ).status
      ).toBe(403);

      // Also verify repository-layer lockAndLoadLiveActorOnlyInTx rejects suspended actor on replay
      // directly (bypassing session middleware) with 403 FORBIDDEN.
      const staleCoOwnerActor = {
        user: {
          id: fx.coOwnerId,
          tenantId: fx.tenantId,
          email: 'coowner@c07b.test',
          displayName: 'CoOwner',
          role: 'member' as const,
          userType: 'member' as const,
          status: 'active' as const,
        },
        ipAddress: '127.0.0.1',
        correlationId: 'c07b-direct-susp-replay',
      };
      await expect(
        updatePermissionById(dbHandle.db, {}, staleCoOwnerActor, {
          permissionId: viewerOwnerPermId,
          role: 'editor',
          expiresAtProvided: false,
          expiresAt: null,
          expectedVersion: 1,
          idempotencyKey: kCoPatchOwner,
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
      await expect(
        revokePermissionById(dbHandle.db, {}, staleCoOwnerActor, {
          permissionId: memberPermId,
          expectedVersion: 1,
          idempotencyKey: kCoRevokeMember,
        })
      ).rejects.toMatchObject({ status: 403, code: 'FORBIDDEN' });
    });

    it('P1-01: prevents key-existence/other-actor oracles before authz and records blocked denial audits', async () => {
      const fx = await createFixture();

      // Owner creates an active permission for viewerId and a co_owner permission for coOwnerId.
      const kOwnerPerm = `k-oracle-owner-${crypto.randomUUID()}`;
      const viewerPermRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kOwnerPerm),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.viewerId,
          role: 'viewer',
          expectedVersion: 0,
        }),
      });
      expect(viewerPermRes.status).toBe(201);
      const viewerPermId = ((await viewerPermRes.json()) as { id: string }).id;

      const coSetupRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, `k-oracle-co-${crypto.randomUUID()}`),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.coOwnerId,
          role: 'co_owner',
          expectedVersion: 0,
        }),
      });
      expect(coSetupRes.status).toBe(201);

      // 1. Nonexistent permissionId: unused key vs owner's used key BOTH return 404 (no 409 oracle).
      const missingId = crypto.randomUUID();
      const missingUnusedPatch = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${missingId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.member, `k-unused-${crypto.randomUUID()}`),
          body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
        }
      );
      const missingUsedPatch = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${missingId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.member, kOwnerPerm),
          body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
        }
      );
      expect(missingUnusedPatch.status).toBe(404);
      expect(missingUsedPatch.status).toBe(404);

      const missingUsedDel = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${missingId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.member, kOwnerPerm),
        }
      );
      expect(missingUsedDel.status).toBe(404);

      // 2. Existing permissionId without permission.manage: unused vs owner's used key BOTH return 403 + blocked audit.
      const unauthPatchUsed = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerPermId}`,
        {
          method: 'PATCH',
          headers: fx.webHeaders(fx.cookies.member, kOwnerPerm, 'c07b-p101-patch-used'),
          body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
        }
      );
      expect(unauthPatchUsed.status).toBe(403);
      const unauthDelUsed = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${viewerPermId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.member, kOwnerPerm, 'c07b-p101-del-used'),
        }
      );
      expect(unauthDelUsed.status).toBe(403);

      // 3. co_owner attempting POST role: 'owner' with owner's used key returns 403 (NOT 409) + blocked audit.
      const coOwnerEscUsed = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, kOwnerPerm, 'c07b-p101-co-owner-esc'),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'owner',
          expectedVersion: 0,
        }),
      });
      expect(coOwnerEscUsed.status).toBe(403);

      for (const [corrId, expectedAction] of [
        ['c07b-p101-patch-used', 'permission.share_denied'],
        ['c07b-p101-del-used', 'permission.delete_denied'],
        ['c07b-p101-co-owner-esc', 'permission.share_denied'],
      ] as const) {
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['action', 'status'])
            .where('tenant_id', '=', fx.tenantId)
            .where('correlation_id', '=', corrId)
            .execute()
        );
        expect(rows).toHaveLength(1);
        expect(rows[0]).toEqual({ action: expectedAction, status: 'blocked' });
      }
    });

    it('P2-04: rolls back permission, audit, outbox, and sync_changes when operation_idempotency insert fails', async () => {
      const fx = await createFixture();
      const failKey = `k-fail-idem-${crypto.randomUUID()}`;
      const fnName = `fail_idem_test_${crypto.randomBytes(4).toString('hex')}`;
      const trgName = `trg_${fnName}`;

      await adminPool.query(`
        CREATE FUNCTION ${fnName}() RETURNS trigger AS $$
        BEGIN
          IF NEW.idempotency_key LIKE 'k-fail-idem-%' THEN
            RAISE EXCEPTION 'synthetic operation_idempotency write failure';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await adminPool.query(`
        CREATE TRIGGER ${trgName}
        BEFORE INSERT ON operation_idempotency
        FOR EACH ROW EXECUTE FUNCTION ${fnName}();
      `);

      try {
        const failedRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
          method: 'POST',
          headers: fx.webHeaders(fx.cookies.owner, failKey),
          body: JSON.stringify({
            targetType: 'folder',
            targetId: fx.folderId,
            granteeType: 'user',
            granteeId: fx.memberId,
            role: 'editor',
            expectedVersion: 0,
          }),
        });
        expect(failedRes.status).toBe(500);

        const memberPerms = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx
            .selectFrom('permissions')
            .select('id')
            .where('tenant_id', '=', fx.tenantId)
            .where('target_id', '=', fx.folderId)
            .where('grantee_id', '=', fx.memberId)
            .execute()
        );
        expect(memberPerms).toHaveLength(0);
        expect(await fx.countEvents({ action: 'permission.granted' })).toEqual({
          audits: 0,
          outbox: 0,
          sync: 1, // folder.create only
        });
      } finally {
        await adminPool.query(`DROP TRIGGER IF EXISTS ${trgName} ON operation_idempotency;`);
        await adminPool.query(`DROP FUNCTION IF EXISTS ${fnName}();`);
      }
    });

    it('R2 P2-02: never misattributes denial audit to deleted permission A when nonexistent B reuses A key', async () => {
      const fx = await createFixture();

      // Grant coOwner as co_owner on fx.folderId, grant member as viewer, then coOwner revokes member with kDelA.
      const kCoSetup = `k-r2p202-co-${crypto.randomUUID()}`;
      const coRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, kCoSetup),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.coOwnerId,
          role: 'co_owner',
          expectedVersion: 0,
        }),
      });
      expect(coRes.status).toBe(201);
      const coPermId = ((await coRes.json()) as { id: string }).id;

      const permARes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.coOwner, `k-r2p202-a-${crypto.randomUUID()}`),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
        }),
      });
      expect(permARes.status).toBe(201);
      const permAId = ((await permARes.json()) as { id: string }).id;

      const kPatchA = `k-r2p202-patch-a-${crypto.randomUUID()}`;
      const patchARes = await fx.app.request(`${APP_ORIGIN}/api/permissions/${permAId}`, {
        method: 'PATCH',
        headers: fx.webHeaders(fx.cookies.coOwner, kPatchA),
        body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
      });
      expect(patchARes.status).toBe(200);

      const kDelA = `k-r2p202-del-a-${crypto.randomUUID()}`;
      const delARes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${permAId}?expectedVersion=2`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.coOwner, kDelA),
        }
      );
      expect(delARes.status).toBe(200);

      const permBId = crypto.randomUUID();
      // While still authorized on A: requesting nonexistent B with kDelA / kPatchA returns 404 and logs 0 audits.
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${permBId}?expectedVersion=2`, {
            method: 'DELETE',
            headers: fx.webHeaders(fx.cookies.coOwner, kDelA, 'c07b-r2p202-del-b-auth'),
          })
        ).status
      ).toBe(404);
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${permBId}`, {
            method: 'PATCH',
            headers: fx.webHeaders(fx.cookies.coOwner, kPatchA, 'c07b-r2p202-patch-b-auth'),
            body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
          })
        ).status
      ).toBe(404);

      // Trash folder and revoke coOwner's manage rights.
      await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        await tx
          .updateTable('folders')
          .set({ deleted_at: new Date() })
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.folderId)
          .execute();
        await tx
          .deleteFrom('permissions')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', coPermId)
          .execute();
      });

      // After losing trashed manage rights on A: requesting nonexistent B with kDelA MUST return 404 and log 0 audits!
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${permBId}?expectedVersion=2`, {
            method: 'DELETE',
            headers: fx.webHeaders(fx.cookies.coOwner, kDelA, 'c07b-r2p202-del-b-unauth'),
          })
        ).status
      ).toBe(404);
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${permBId}`, {
            method: 'PATCH',
            headers: fx.webHeaders(fx.cookies.coOwner, kPatchA, 'c07b-r2p202-patch-b-unauth'),
            body: JSON.stringify({ role: 'editor', expectedVersion: 1 }),
          })
        ).status
      ).toBe(404);

      for (const corrId of [
        'c07b-r2p202-del-b-auth',
        'c07b-r2p202-patch-b-auth',
        'c07b-r2p202-del-b-unauth',
        'c07b-r2p202-patch-b-unauth',
      ]) {
        const rows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
          tx
            .selectFrom('audit_logs')
            .select(['action', 'target_id'])
            .where('tenant_id', '=', fx.tenantId)
            .where('correlation_id', '=', corrId)
            .execute()
        );
        expect(rows).toHaveLength(0);
      }

      // Sanity: same actor retrying A itself still records exactly 1 blocked permission.delete_denied for A.
      expect(
        (
          await fx.app.request(`${APP_ORIGIN}/api/permissions/${permAId}?expectedVersion=2`, {
            method: 'DELETE',
            headers: fx.webHeaders(fx.cookies.coOwner, kDelA, 'c07b-r2p202-del-a-unauth'),
          })
        ).status
      ).toBe(404);
      const deniedARows = await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .selectFrom('audit_logs')
          .select(['action', 'status', 'target_id'])
          .where('tenant_id', '=', fx.tenantId)
          .where('correlation_id', '=', 'c07b-r2p202-del-a-unauth')
          .execute()
      );
      expect(deniedARows).toEqual([
        { action: 'permission.delete_denied', status: 'blocked', target_id: permAId },
      ]);
    });

    it('R2 P3-01: fails closed with 409 IDEMPOTENCY_CONFLICT when Branch A sees an active row alongside a committed permission.revoke record', async () => {
      const fx = await createFixture();
      const createRes = await fx.app.request(`${APP_ORIGIN}/api/permissions`, {
        method: 'POST',
        headers: fx.webHeaders(fx.cookies.owner, `k-r2p301-setup-${crypto.randomUUID()}`),
        body: JSON.stringify({
          targetType: 'folder',
          targetId: fx.folderId,
          granteeType: 'user',
          granteeId: fx.memberId,
          role: 'viewer',
          expectedVersion: 0,
        }),
      });
      expect(createRes.status).toBe(201);
      const permId = ((await createRes.json()) as { id: string }).id;

      const conflictKey = `k-r2p301-revoke-${crypto.randomUUID()}`;
      const payloadHash = canonicalIdempotencyPayloadHash({
        permissionId: permId,
        expectedVersion: 1,
      });

      await withTenantTransaction(dbHandle.db, fx.tenantId, (tx) =>
        tx
          .insertInto('operation_idempotency')
          .values({
            tenant_id: fx.tenantId,
            idempotency_key: conflictKey,
            actor_id: fx.ownerId,
            operation_id: `op-r2p301-${crypto.randomUUID()}`,
            action: 'permission.revoke',
            payload_hash: payloadHash,
            result_json: {
              id: permId,
              targetType: 'folder',
              targetId: fx.folderId,
              folderId: fx.folderId,
              revokedRole: 'viewer',
            },
          })
          .execute()
      );

      const snapshotBefore = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        const tenant = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', fx.tenantId)
          .executeTakeFirstOrThrow();
        const memberUser = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.memberId)
          .executeTakeFirstOrThrow();
        return {
          authzEpoch: String(tenant.authz_epoch),
          memberPermissionEpoch: String(memberUser.permission_epoch),
          revokedEvents: await fx.countEvents({ action: 'permission.revoked' }),
        };
      });

      const conflictRes = await fx.app.request(
        `${APP_ORIGIN}/api/permissions/${permId}?expectedVersion=1`,
        {
          method: 'DELETE',
          headers: fx.webHeaders(fx.cookies.owner, conflictKey),
        }
      );
      expect(conflictRes.status).toBe(409);
      expect(((await conflictRes.json()) as { code: string }).code).toBe('IDEMPOTENCY_CONFLICT');

      const snapshotAfter = await withTenantTransaction(dbHandle.db, fx.tenantId, async (tx) => {
        const permRow = await tx
          .selectFrom('permissions')
          .select(['id', 'role', 'version'])
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', permId)
          .executeTakeFirst();
        const tenant = await tx
          .selectFrom('tenants')
          .select('authz_epoch')
          .where('id', '=', fx.tenantId)
          .executeTakeFirstOrThrow();
        const memberUser = await tx
          .selectFrom('users')
          .select('permission_epoch')
          .where('tenant_id', '=', fx.tenantId)
          .where('id', '=', fx.memberId)
          .executeTakeFirstOrThrow();
        return {
          permRow,
          authzEpoch: String(tenant.authz_epoch),
          memberPermissionEpoch: String(memberUser.permission_epoch),
          revokedEvents: await fx.countEvents({ action: 'permission.revoked' }),
        };
      });

      expect(snapshotAfter.permRow).toEqual({ id: permId, role: 'viewer', version: '1' });
      expect(snapshotAfter.authzEpoch).toBe(snapshotBefore.authzEpoch);
      expect(snapshotAfter.memberPermissionEpoch).toBe(snapshotBefore.memberPermissionEpoch);
      expect(snapshotAfter.revokedEvents).toEqual(snapshotBefore.revokedEvents);
    });
  }
);
