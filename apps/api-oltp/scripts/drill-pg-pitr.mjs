#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import pg from 'pg';
import { createOltpDb, withTenantTransaction } from '../dist/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../dist/db/migrate.js';
import {
  buildRoleUrl,
  parseArgValue,
  resolveDockerHostPort,
  sleep,
  waitForPgReady,
} from './lib/bench-utils.mjs';

const { Pool } = pg;

const PG_IMAGE = 'postgres:18-alpine';
const RESTORE_POINT_NAME = 'ac25_before_disaster';
const APP_ROLE = 'files_app_pitr';

function runDocker(args, opts = {}) {
  const res = spawnSync('docker', args, {
    encoding: 'utf8',
    stdio: opts.stdio ?? 'pipe',
  });
  if (res.status !== 0 && !opts.allowFail) {
    throw new Error(
      `docker ${args.join(' ')} failed (status=${res.status}): ${res.stderr || res.stdout}`
    );
  }
  return res;
}

async function seedFile(db, tenantId, userId, folderId, fileId, name, actionName) {
  await withTenantTransaction(db, tenantId, async (tx) => {
    await tx
      .insertInto('files')
      .values({
        id: fileId,
        tenant_id: tenantId,
        folder_id: folderId,
        name,
        extension: 'pdf',
        mime_type: 'application/pdf',
        size_bytes: '4096',
        upload_state: 'active',
        classification: 'confidential',
        version: '1',
        created_by: userId,
        updated_by: userId,
      })
      .execute();
    const opId = `op-${fileId}`;
    await tx
      .insertInto('audit_logs')
      .values({
        id: `audit-${fileId}`,
        tenant_id: tenantId,
        operation_id: opId,
        actor_id: userId,
        actor_email: `${userId}@example.test`,
        action: actionName,
        target_type: 'file',
        target_id: fileId,
        status: 'allowed',
        metadata_json: { fileName: name },
      })
      .execute();
    await tx
      .insertInto('outbox_events')
      .values({
        id: `outbox-${fileId}`,
        tenant_id: tenantId,
        operation_id: opId,
        event_type: actionName,
        sink: 'retraced',
        payload_json: { fileId, fileName: name },
        status: 'pending',
      })
      .execute();
  });
}

async function main() {
  const jsonOut = parseArgValue(process.argv, '--json=', null);
  const suffix = crypto.randomBytes(4).toString('hex');
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const appPassword = `app_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_pitr';

  const walVol = `files-pitr-wal-${suffix}`;
  const backupVol = `files-pitr-backup-${suffix}`;
  const restoreVol = `files-pitr-restore-${suffix}`;
  const primaryName = `files-pitr-primary-${suffix}`;
  const recoveryName = `files-pitr-recovery-${suffix}`;

  let primaryAdminPool = null;
  let primaryAppDb = null;
  let recoveryAdminPool = null;
  let recoveryAppDb = null;

  try {
    runDocker(['info', '--format', '{{.ServerVersion}}']);

    // 1. Create ephemeral named volumes owned by postgres (UID/GID 70 in alpine postgres)
    console.log('[drill-pg-pitr] Creating ephemeral Docker volumes...');
    for (const v of [walVol, backupVol, restoreVol]) {
      runDocker(['volume', 'create', v]);
    }
    runDocker([
      'run',
      '--rm',
      '-v',
      `${walVol}:/wal_archive`,
      '-v',
      `${backupVol}:/basebackup`,
      '-v',
      `${restoreVol}:/pitr_data`,
      '--entrypoint',
      'sh',
      PG_IMAGE,
      '-c',
      'chown -R postgres:postgres /wal_archive /basebackup /pitr_data && chmod 700 /wal_archive /basebackup /pitr_data',
    ]);

    // 2. Start primary PostgreSQL 18 with WAL archiving enabled
    console.log('[drill-pg-pitr] Starting Primary PostgreSQL 18 with WAL archiving...');
    runDocker([
      'run',
      '-d',
      '--rm',
      '--name',
      primaryName,
      '-e',
      'POSTGRES_USER=postgres',
      '-e',
      `POSTGRES_PASSWORD=${pgPassword}`,
      '-e',
      `POSTGRES_DB=${dbName}`,
      '-v',
      `${walVol}:/wal_archive`,
      '-v',
      `${backupVol}:/basebackup`,
      '-p',
      '127.0.0.1:0:5432',
      PG_IMAGE,
      '-c',
      'wal_level=replica',
      '-c',
      'archive_mode=on',
      '-c',
      'archive_command=test ! -f /wal_archive/%f && cp %p /wal_archive/%f',
      '-c',
      'max_wal_senders=4',
      '-c',
      'archive_timeout=5',
    ]);

    const primaryPort = resolveDockerHostPort(primaryName, '5432/tcp');
    const primaryAdminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${primaryPort}/${dbName}`;
    await waitForPgReady(primaryAdminUrl, 30_000);

    primaryAdminPool = new Pool({ connectionString: primaryAdminUrl, max: 4 });
    const pgVersion = (await primaryAdminPool.query('SHOW server_version')).rows[0]?.server_version ?? 'unknown';
    await runOltpMigrations(primaryAdminPool);
    await provisionAppRuntimeRole(primaryAdminPool, { roleName: APP_ROLE, password: appPassword });

    // Verify FORCE RLS on all 36 public tenant/app tables
    const rlsRes = await primaryAdminPool.query(
      `SELECT COUNT(*)::int AS total
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind = 'r'
          AND c.relrowsecurity = true
          AND c.relforcerowsecurity = true`
    );
    const forceRlsTableCount = rlsRes.rows[0]?.total ?? 0;
    if (forceRlsTableCount < 36) {
      throw new Error(`Expected >= 36 FORCE RLS tables before backup, got ${forceRlsTableCount}`);
    }

    primaryAppDb = createOltpDb(buildRoleUrl(primaryAdminUrl, APP_ROLE, appPassword), { max: 4 });

    const tenantA = 'tenant-pitr-a';
    const tenantB = 'tenant-pitr-b';
    const userA = 'user-pitr-a';
    const userB = 'user-pitr-b';
    const folderA = 'folder-pitr-a';
    const folderB = 'folder-pitr-b';

    // 3. Insert T0 Pre-Backup state
    for (const [tid, uid, fid] of [
      [tenantA, userA, folderA],
      [tenantB, userB, folderB],
    ]) {
      await withTenantTransaction(primaryAppDb.db, tid, async (tx) => {
        await tx.insertInto('tenants').values({ id: tid, name: tid, slug: tid }).execute();
        await tx
          .insertInto('users')
          .values({
            id: uid,
            tenant_id: tid,
            email: `${uid}@example.test`,
            display_name: uid,
            role: 'sys_admin',
            user_type: 'member',
            status: 'active',
          })
          .execute();
        await tx
          .insertInto('folders')
          .values({
            id: fid,
            tenant_id: tid,
            parent_id: null,
            name: 'Root',
            depth: 0,
            version: '1',
            classification: 'confidential',
            created_by: uid,
          })
          .execute();
        await tx
          .insertInto('folder_closures')
          .values({ tenant_id: tid, ancestor_id: fid, descendant_id: fid, depth: 0 })
          .execute();
      });
    }
    await seedFile(primaryAppDb.db, tenantA, userA, folderA, 'file-pre-backup', 'pre-backup-doc.pdf', 'file.created');
    await seedFile(primaryAppDb.db, tenantB, userB, folderB, 'file-tenant-b', 'tenant-b-secret.pdf', 'file.created');

    // 4. Physical base backup (pg_basebackup)
    console.log('[drill-pg-pitr] Taking physical pg_basebackup (-Ft -z -X none)...');
    const backupStart = performance.now();
    await primaryAdminPool.query('CHECKPOINT');
    runDocker([
      'exec',
      '-u',
      'postgres',
      primaryName,
      'pg_basebackup',
      '-U',
      'postgres',
      '-D',
      '/basebackup/base',
      '-Ft',
      '-z',
      '-X',
      'none',
      '-c',
      'fast',
    ]);
    const backupDurationMs = Number((performance.now() - backupStart).toFixed(2));
    const sizeOut = runDocker([
      'exec',
      '-u',
      'postgres',
      primaryName,
      'sh',
      '-c',
      'stat -c %s /basebackup/base/base.tar.gz',
    ]);
    const baseBackupBytes = Number.parseInt(sizeOut.stdout.trim(), 10);

    // 5. Insert T1 Post-Backup committed critical data + named restore point
    await seedFile(
      primaryAppDb.db,
      tenantA,
      userA,
      folderA,
      'file-post-backup-critical',
      'post-backup-critical.pdf',
      'file.created'
    );
    const rpRes = await primaryAdminPool.query(
      'SELECT lsn::text AS lsn, pg_walfile_name(lsn) AS wal_file, now()::text AS target_ts FROM pg_create_restore_point($1) AS lsn',
      [RESTORE_POINT_NAME]
    );
    const restorePointLsn = rpRes.rows[0]?.lsn;
    const restorePointWalFile = rpRes.rows[0]?.wal_file;
    const restorePointTs = rpRes.rows[0]?.target_ts;
    if (!restorePointWalFile || !/^[0-9A-F]{24}$/.test(restorePointWalFile)) {
      throw new Error(`Unexpected restore point WAL file name: ${JSON.stringify(restorePointWalFile)}`);
    }
    await primaryAdminPool.query('SELECT pg_switch_wal()');

    // 6. Simulate T2 catastrophic operator error after restore point
    await withTenantTransaction(primaryAppDb.db, tenantA, async (tx) => {
      await tx
        .deleteFrom('files')
        .where('tenant_id', '=', tenantA)
        .where('id', '=', 'file-post-backup-critical')
        .execute();
    });
    await seedFile(
      primaryAppDb.db,
      tenantA,
      userA,
      folderA,
      'file-after-disaster',
      'after-disaster-marker.pdf',
      'file.created'
    );
    await primaryAdminPool.query('SELECT pg_switch_wal()');

    // Verify disaster happened on primary
    const primaryCheck = await withTenantTransaction(primaryAppDb.db, tenantA, async (tx) => {
      const rows = await tx.selectFrom('files').select('name').orderBy('name').execute();
      return rows.map((r) => r.name);
    });
    if (
      primaryCheck.includes('post-backup-critical.pdf') ||
      !primaryCheck.includes('after-disaster-marker.pdf')
    ) {
      throw new Error(`Unexpected primary state after simulated disaster: ${JSON.stringify(primaryCheck)}`);
    }

    // Wait until the exact WAL segment containing `restorePointLsn` has finished archiving
    // (confirmed by both the archive file and PostgreSQL's `.done` status marker, ignoring `.backup` history files).
    let restorePointArchived = false;
    let lastArchivedWal = null;
    const archiveDeadline = Date.now() + 30_000;
    while (Date.now() < archiveDeadline) {
      const statRes = await primaryAdminPool.query(
        'SELECT last_archived_wal FROM pg_stat_archiver'
      );
      lastArchivedWal = statRes.rows[0]?.last_archived_wal ?? null;

      const checkOut = runDocker(
        [
          'exec',
          '-u',
          'postgres',
          primaryName,
          'sh',
          '-c',
          `test -f /wal_archive/${restorePointWalFile} && test -f "$PGDATA/pg_wal/archive_status/${restorePointWalFile}.done"`,
        ],
        { allowFail: true }
      );
      if (checkOut.status === 0) {
        restorePointArchived = true;
        break;
      }
      await sleep(250);
    }
    if (!restorePointArchived) {
      throw new Error(
        `Timed out waiting for restore-point WAL segment ${restorePointWalFile} (LSN ${restorePointLsn}) to finish archiving (last_archived_wal=${lastArchivedWal})`
      );
    }

    const lsOut = runDocker([
      'exec',
      '-u',
      'postgres',
      primaryName,
      'sh',
      '-c',
      "ls -1 /wal_archive | grep -Ec '^[0-9A-F]{24}$' || true",
    ]);
    const walCount = Number.parseInt(lsOut.stdout.trim(), 10) || 0;
    console.log(
      `[drill-pg-pitr] Confirmed restore-point WAL ${restorePointWalFile} archived (total WAL segments=${walCount}, last_archived_wal=${lastArchivedWal}). Base backup=${baseBackupBytes} bytes.`
    );

    // 7. Start RTO timer & restore from base backup + archived WAL to named restore point
    console.log(`[drill-pg-pitr] Restoring PostgreSQL 18 to restore point '${RESTORE_POINT_NAME}'...`);
    const rtoStart = performance.now();
    const autoConf = [
      "restore_command = 'cp /wal_archive/%f %p'",
      `recovery_target_name = '${RESTORE_POINT_NAME}'`,
      "recovery_target_action = 'promote'",
      "archive_mode = 'off'",
    ].join('\n');

    const autoConfB64 = Buffer.from(autoConf + '\n', 'utf8').toString('base64');

    runDocker([
      'run',
      '--rm',
      '-v',
      `${backupVol}:/basebackup:ro`,
      '-v',
      `${restoreVol}:/pitr_data`,
      '--entrypoint',
      'sh',
      PG_IMAGE,
      '-c',
      [
        'set -e',
        'rm -rf /pitr_data/*',
        'tar -xzf /basebackup/base/base.tar.gz -C /pitr_data',
        'mkdir -p /pitr_data/pg_wal/archive_status',
        'touch /pitr_data/recovery.signal',
        `printf '%s' '${autoConfB64}' | base64 -d >> /pitr_data/postgresql.auto.conf`,
        'chown -R postgres:postgres /pitr_data',
        'chmod 700 /pitr_data',
      ].join(' && '),
    ]);

    runDocker([
      'run',
      '-d',
      '--rm',
      '--name',
      recoveryName,
      '-e',
      'PGDATA=/var/lib/postgresql/pitr_data',
      '-v',
      `${walVol}:/wal_archive:ro`,
      '-v',
      `${restoreVol}:/var/lib/postgresql/pitr_data`,
      '-p',
      '127.0.0.1:0:5432',
      PG_IMAGE,
    ]);

    const recoveryPort = resolveDockerHostPort(recoveryName, '5432/tcp');
    const recoveryAdminUrl = `postgres://postgres:${pgPassword}@127.0.0.1:${recoveryPort}/${dbName}`;
    await waitForPgReady(recoveryAdminUrl, 45_000);

    recoveryAdminPool = new Pool({ connectionString: recoveryAdminUrl, max: 4 });
    let promoted = false;
    for (let i = 0; i < 60; i += 1) {
      const res = await recoveryAdminPool.query('SELECT pg_is_in_recovery() AS in_recovery');
      if (res.rows[0]?.in_recovery === false) {
        promoted = true;
        break;
      }
      await sleep(250);
    }
    if (!promoted) {
      throw new Error('Recovery PostgreSQL did not exit recovery / promote in time');
    }
    const rtoMs = Number((performance.now() - rtoStart).toFixed(2));

    // 8. Post-recovery integrity & FORCE RLS assertions via NOBYPASSRLS runtime role
    recoveryAppDb = createOltpDb(buildRoleUrl(recoveryAdminUrl, APP_ROLE, appPassword), { max: 4 });

    const roleCheck = await recoveryAdminPool.query(
      'SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1',
      [APP_ROLE]
    );
    if (roleCheck.rows[0]?.rolsuper !== false || roleCheck.rows[0]?.rolbypassrls !== false) {
      throw new Error(`Runtime role privilege check failed: ${JSON.stringify(roleCheck.rows[0])}`);
    }

    const recoveredA = await withTenantTransaction(recoveryAppDb.db, tenantA, async (tx) => {
      const files = await tx.selectFrom('files').select('name').orderBy('name').execute();
      const audits = await tx.selectFrom('audit_logs').select('id').orderBy('id').execute();
      const outbox = await tx.selectFrom('outbox_events').select('id').orderBy('id').execute();
      return {
        files: files.map((f) => f.name),
        audits: audits.map((a) => a.id),
        outbox: outbox.map((o) => o.id),
      };
    });
    const recoveredB = await withTenantTransaction(recoveryAppDb.db, tenantB, async (tx) => {
      const files = await tx.selectFrom('files').select('name').orderBy('name').execute();
      return files.map((f) => f.name);
    });
    const unsetRows = (await recoveryAppDb.pool.query('SELECT COUNT(*)::int AS cnt FROM files')).rows[0]?.cnt ?? -1;

    const checks = {
      preBackupPresent: recoveredA.files.includes('pre-backup-doc.pdf'),
      postBackupWalReplayed: recoveredA.files.includes('post-backup-critical.pdf'),
      postDisasterAbsent: !recoveredA.files.includes('after-disaster-marker.pdf'),
      auditLogsIntact:
        recoveredA.audits.includes('audit-file-pre-backup') &&
        recoveredA.audits.includes('audit-file-post-backup-critical'),
      outboxEventsIntact:
        recoveredA.outbox.includes('outbox-file-pre-backup') &&
        recoveredA.outbox.includes('outbox-file-post-backup-critical'),
      rlsTenantAIsolated: !recoveredA.files.includes('tenant-b-secret.pdf'),
      rlsTenantBIntact: recoveredB.length === 1 && recoveredB[0] === 'tenant-b-secret.pdf',
      rlsUnsetZeroRows: unsetRows === 0,
      runtimeRoleLeastPrivilege: true,
    };

    for (const [k, v] of Object.entries(checks)) {
      if (!v) {
        throw new Error(`Post-recovery assertion failed: ${k}=${v} (recoveredA=${JSON.stringify(recoveredA)}, recoveredB=${JSON.stringify(recoveredB)})`);
      }
    }

    const postRlsRes = await recoveryAdminPool.query(
      `SELECT COUNT(*)::int AS total
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind = 'r'
          AND c.relrowsecurity = true
          AND c.relforcerowsecurity = true`
    );
    const postForceRlsCount = postRlsRes.rows[0]?.total ?? 0;
    if (postForceRlsCount !== forceRlsTableCount) {
      throw new Error(`FORCE RLS count drift: before=${forceRlsTableCount} after=${postForceRlsCount}`);
    }

    const report = {
      timestamp: new Date().toISOString(),
      postgresVersion: pgVersion,
      restorePointName: RESTORE_POINT_NAME,
      restorePointLsn,
      restorePointTs,
      forceRlsTablesVerified: postForceRlsCount,
      backupDurationMs,
      baseBackupBytes,
      baseBackupMiB: Number((baseBackupBytes / (1024 * 1024)).toFixed(2)),
      archivedWalSegments: walCount,
      rtoMs,
      rtoSec: Number((rtoMs / 1000).toFixed(2)),
      rpoPreRestorePointTxLost: 0,
      primaryAfterDisasterFiles: primaryCheck,
      recoveredTenantAFiles: recoveredA.files,
      recoveredTenantBFiles: recoveredB,
      checks,
      status: 'PASS',
    };

    console.log('\n[drill-pg-pitr] === PostgreSQL 18 PITR Recovery Drill Report ===');
    console.log(JSON.stringify(report, null, 2));

    if (jsonOut) {
      fs.mkdirSync(path.dirname(path.resolve(jsonOut)), { recursive: true });
      fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`[drill-pg-pitr] Wrote JSON report to ${path.resolve(jsonOut)}`);
    }
  } finally {
    if (recoveryAppDb) await recoveryAppDb.close().catch(() => {});
    if (recoveryAdminPool) await recoveryAdminPool.end().catch(() => {});
    if (primaryAppDb) await primaryAppDb.close().catch(() => {});
    if (primaryAdminPool) await primaryAdminPool.end().catch(() => {});
    runDocker(['rm', '-fv', recoveryName, primaryName], { allowFail: true });
    runDocker(['volume', 'rm', '-f', restoreVol, backupVol, walVol], { allowFail: true });
  }
}

main().catch((err) => {
  console.error('[drill-pg-pitr] Fatal error:', err);
  process.exit(1);
});
