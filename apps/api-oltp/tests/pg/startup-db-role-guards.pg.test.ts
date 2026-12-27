import crypto from 'node:crypto';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOltpApp } from '../../src/app.js';
import {
  createOltpDb,
  withTenantTransaction,
  type OltpDbHandle,
} from '../../src/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../../src/db/migrate.js';
import { createOidcConfigFromEnv } from '../../src/domain/oidc.js';
import { validateStartupEnvironment } from '../../src/security/startup-guards.js';
import { assertNonPrivilegedDbRole } from '../../src/server.js';

const ADMIN_URL = process.env.OLTP_PG_ADMIN_URL;
const APP_ROLE = 'files_app';
const APP_PASSWORD = `App_${crypto.randomBytes(12).toString('hex')}`;

function buildRoleUrl(adminUrl: string, roleName: string, password: string): string {
  const url = new URL(adminUrl);
  url.username = roleName;
  url.password = password;
  return url.toString();
}

describe.skipIf(!ADMIN_URL)(
  'Issue #48 (C-09d): PostgreSQL runtime role & transitive membership startup guards',
  () => {
    let adminPool: Pool;
    const suffix = crypto.randomBytes(4).toString('hex');
    const createdRoles: string[] = [];
    const openHandles: OltpDbHandle[] = [];

    const mkRole = async (name: string, clauses: string): Promise<{ name: string; password: string }> => {
      const fullName = `c09d_${name}_${suffix}`;
      const password = `Pw_${crypto.randomBytes(12).toString('hex')}`;
      await adminPool.query(`CREATE ROLE "${fullName}" ${clauses} PASSWORD '${password}'`);
      createdRoles.push(fullName);
      return { name: fullName, password };
    };

    const mkGroup = async (name: string): Promise<string> => {
      const fullName = `c09d_grp_${name}_${suffix}`;
      await adminPool.query(`CREATE ROLE "${fullName}" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE`);
      createdRoles.push(fullName);
      return fullName;
    };

    const openRoleDb = (roleName: string, password: string): OltpDbHandle => {
      const handle = createOltpDb(buildRoleUrl(ADMIN_URL!, roleName, password), { max: 2 });
      openHandles.push(handle);
      return handle;
    };

    beforeAll(async () => {
      adminPool = new Pool({ connectionString: ADMIN_URL! });
      await runOltpMigrations(adminPool, { installPgBoss: true });
      await provisionAppRuntimeRole(adminPool, {
        roleName: APP_ROLE,
        password: APP_PASSWORD,
      });
    });

    afterAll(async () => {
      for (const h of openHandles) {
        await h.close().catch(() => undefined);
      }
      for (const role of [...createdRoles].reverse()) {
        await adminPool.query(`DROP ROLE IF EXISTS "${role}"`).catch(() => undefined);
      }
      await adminPool.end().catch(() => undefined);
    });

    it('allows least-privilege files_app runtime role', async () => {
      const appHandle = openRoleDb(APP_ROLE, APP_PASSWORD);
      const res = await assertNonPrivilegedDbRole(appHandle.db, {
        env: { NODE_ENV: 'production' },
      });
      expect(res.isSuperuser).toBe(false);
      expect(res.bypassRls).toBe(false);
      expect(res.isCreateRole).toBe(false);
      expect(res.isMemberOfSuperuser).toBe(false);
      expect(res.isMemberOfBypassRls).toBe(false);
      expect(res.isMemberOfCreateRole).toBe(false);
      expect(res.ownsOrMemberOfTableOwner).toBe(false);
    });

    it('rejects direct SUPERUSER and direct table-owner (migrator) roles', async () => {
      const adminDb = createOltpDb(ADMIN_URL!, { max: 2 });
      openHandles.push(adminDb);
      await expect(
        assertNonPrivilegedDbRole(adminDb.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/owns_or_member_of_table_owner=true|rolsuper=true/);
    });

    it('rejects direct BYPASSRLS role', async () => {
      const bypassRole = await mkRole('bypass', 'LOGIN NOSUPERUSER BYPASSRLS NOCREATEROLE');
      const handle = openRoleDb(bypassRole.name, bypassRole.password);
      await expect(
        assertNonPrivilegedDbRole(handle.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/rolbypassrls=true/);
    });

    it('rejects direct member of SUPERUSER (both INHERIT and NOINHERIT)', async () => {
      const adminRoleRes = await adminPool.query<{ rolname: string }>(
        'SELECT current_user::text AS rolname'
      );
      const adminRoleName = adminRoleRes.rows[0]!.rolname;

      const superInherit = await mkRole('sup_inh', 'LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE');
      await adminPool.query(`GRANT "${adminRoleName}" TO "${superInherit.name}"`);
      const hInh = openRoleDb(superInherit.name, superInherit.password);
      await expect(
        assertNonPrivilegedDbRole(hInh.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/member_of_super=true|owns_or_member_of_table_owner=true/);

      const superNoInherit = await mkRole(
        'sup_noinh',
        'LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE'
      );
      await adminPool.query(`GRANT "${adminRoleName}" TO "${superNoInherit.name}"`);
      const hNoInh = openRoleDb(superNoInherit.name, superNoInherit.password);
      await expect(
        assertNonPrivilegedDbRole(hNoInh.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/member_of_super=true|owns_or_member_of_table_owner=true/);
    });

    it('rejects transitive 2-hop member of table owner and BYPASSRLS role', async () => {
      const ownerRes = await adminPool.query<{ tableowner: string }>(
        "SELECT tableowner::text AS tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'tenants'"
      );
      const tableOwner = ownerRes.rows[0]!.tableowner;

      const midOwnerGrp = await mkGroup('owner_mid');
      const leafOwner = await mkRole('owner_leaf', 'LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE');
      await adminPool.query(`GRANT "${tableOwner}" TO "${midOwnerGrp}"`);
      await adminPool.query(`GRANT "${midOwnerGrp}" TO "${leafOwner.name}"`);
      const hOwnerLeaf = openRoleDb(leafOwner.name, leafOwner.password);
      await expect(
        assertNonPrivilegedDbRole(hOwnerLeaf.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/owns_or_member_of_table_owner=true/);

      const midBypassGrp = await mkGroup('bypass_mid');
      const leafBypass = await mkRole('bypass_leaf', 'LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE');
      await adminPool.query(`GRANT files_auth_lookup_owner TO "${midBypassGrp}"`);
      await adminPool.query(`GRANT "${midBypassGrp}" TO "${leafBypass.name}"`);
      const hBypassLeaf = openRoleDb(leafBypass.name, leafBypass.password);
      await expect(
        assertNonPrivilegedDbRole(hBypassLeaf.db, { env: { NODE_ENV: 'production' } })
      ).rejects.toThrow(/member_of_bypassrls=true/);
    });

    it('still refuses allowPrivileged override in production and unset NODE_ENV', async () => {
      const adminDb = createOltpDb(ADMIN_URL!, { max: 2 });
      openHandles.push(adminDb);
      await expect(
        assertNonPrivilegedDbRole(adminDb.db, {
          allowPrivileged: true,
          env: { NODE_ENV: 'production' },
        })
      ).rejects.toThrow(/OLTP_ALLOW_PRIVILEGED_DB_ROLE/);
      await expect(
        assertNonPrivilegedDbRole(adminDb.db, {
          allowPrivileged: true,
          env: {},
        })
      ).rejects.toThrow(/OLTP_ALLOW_PRIVILEGED_DB_ROLE/);
    });

    it('supports development login end-to-end when NODE_ENV=development', async () => {
      const appHandle = openRoleDb(APP_ROLE, APP_PASSWORD);
      const tenantId = `tenant-c09d-dev-${suffix}`;
      const userId = `user-c09d-dev-${suffix}`;
      await withTenantTransaction(appHandle.db, tenantId, async (tx) => {
        await tx
          .insertInto('tenants')
          .values({ id: tenantId, name: 'C09d Dev Tenant', slug: tenantId })
          .execute();
        await tx
          .insertInto('users')
          .values({
            id: userId,
            tenant_id: tenantId,
            email: `dev-${suffix}@example.test`,
            display_name: 'Dev Synthetic Member',
            role: 'member',
            user_type: 'member',
            status: 'active',
          })
          .execute();
      });

      const devEnv: NodeJS.ProcessEnv = {
        NODE_ENV: 'development',
        APP_ORIGIN: 'http://127.0.0.1:13099',
        OIDC_STATE_COOKIE_KEY: `R4tY8uI2oP6aS9dF3gH7jK1lZ5xC0vBn`,
        OIDC_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
        OLTP_ALLOW_INSECURE_LOCAL_COOKIES: 'true',
        ALLOW_DEV_AUTH: 'true',
        DEFAULT_TENANT_ID: tenantId,
      };
      const prevNodeEnv = process.env.NODE_ENV;
      process.env.NODE_ENV = 'development';
      try {
        expect(validateStartupEnvironment(devEnv).effectiveEnv).toBe('development');
        const oidc = createOidcConfigFromEnv(devEnv);
        const app = createOltpApp({
          db: appHandle.db,
          oidc,
          allowDevAuth: true,
          devAuthTenantId: tenantId,
        });

        const accountsRes = await app.request('http://127.0.0.1:13099/auth/dev-accounts');
        expect(accountsRes.status).toBe(200);
        const accountsBody = (await accountsRes.json()) as {
          accounts: Array<{ id: string }>;
        };
        expect(accountsBody.accounts.some((a) => a.id === userId)).toBe(true);

        const loginRes = await app.request('http://127.0.0.1:13099/auth/dev-login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'http://127.0.0.1:13099',
          },
          body: JSON.stringify({ userId }),
        });
        expect(loginRes.status).toBe(200);
        const setCookie = loginRes.headers.get('set-cookie');
        expect(setCookie).toContain('files_session_local=');
        const cookiePair = setCookie!.split(';')[0]!;

        const meRes = await app.request('http://127.0.0.1:13099/api/auth/me', {
          headers: { Cookie: cookiePair },
        });
        expect(meRes.status).toBe(200);
        const meBody = (await meRes.json()) as { user: { id: string; tenantId: string } };
        expect(meBody.user.id).toBe(userId);
        expect(meBody.user.tenantId).toBe(tenantId);
      } finally {
        if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = prevNodeEnv;
        await withTenantTransaction(appHandle.db, tenantId, async (tx) => {
          await tx.deleteFrom('sessions').where('tenant_id', '=', tenantId).execute();
          await tx.deleteFrom('audit_logs').where('tenant_id', '=', tenantId).execute();
          await tx.deleteFrom('outbox_events').where('tenant_id', '=', tenantId).execute();
          await tx.deleteFrom('users').where('tenant_id', '=', tenantId).execute();
          await tx.deleteFrom('tenants').where('id', '=', tenantId).execute();
        }).catch(() => undefined);
      }
    });
  }
);
