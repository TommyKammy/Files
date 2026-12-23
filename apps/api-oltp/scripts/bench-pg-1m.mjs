#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import pg from 'pg';
import { createOltpDb, withTenantTransaction } from '../dist/db/connection.js';
import { provisionAppRuntimeRole, runOltpMigrations } from '../dist/db/migrate.js';
import {
  listAndSearchAuthorizedFiles,
  resolveAuthzEpoch,
  resolveTargetAccess,
} from '../dist/repositories/authorization-repository.js';
import { listTenantClassificationStorageStatsInTx } from '../dist/repositories/cas-repository.js';
import {
  buildRoleUrl,
  extractExplainMetrics,
  parseArgValue,
  parsePositiveIntArg,
  resolveDockerHostPort,
  summarizeLatencies,
  waitForPgReady,
} from './lib/bench-utils.mjs';

const { Pool } = pg;

const DEFAULT_TENANT_ID = 'tenant-default';
const OTHER_TENANT_ID = 'tenant-other';
const USERS_COUNT = 1_000;
const GROUPS_COUNT = 50;
const FOLDERS_COUNT = 30_000;
const HOTSPOT_FILES_TARGET = 50_000;
const AI_QUEUE_TARGET = 5_000;
const FILE_CHUNK_SIZE = 200_000;

function runCmd(cmd, args, opts = {}) {
  return spawnSync(cmd, args, {
    encoding: 'utf8',
    stdio: opts.stdio ?? 'pipe',
  });
}

function startEphemeralPostgres() {
  const dockerCheck = runCmd('docker', ['info', '--format', '{{.ServerVersion}}']);
  if (dockerCheck.status !== 0) {
    throw new Error(`Docker daemon is required when OLTP_PG_ADMIN_URL is unset: ${dockerCheck.stderr}`);
  }
  const containerName = `files-ac25-pg1m-${crypto.randomBytes(4).toString('hex')}`;
  const pgPassword = `pg_${crypto.randomBytes(12).toString('hex')}`;
  const dbName = 'files_oltp_bench';

  const startRes = runCmd('docker', [
    'run',
    '-d',
    '--rm',
    '--name',
    containerName,
    '-e',
    'POSTGRES_USER=postgres',
    '-e',
    `POSTGRES_PASSWORD=${pgPassword}`,
    '-e',
    `POSTGRES_DB=${dbName}`,
    '-p',
    '127.0.0.1:0:5432',
    'postgres:18-alpine',
    '-c',
    'shared_buffers=512MB',
    '-c',
    'work_mem=32MB',
    '-c',
    'maintenance_work_mem=256MB',
  ]);
  if (startRes.status !== 0) {
    throw new Error(`Failed to start postgres:18-alpine: ${startRes.stderr || startRes.stdout}`);
  }
  const port = resolveDockerHostPort(containerName, '5432/tcp');
  return {
    containerName,
    adminUrl: `postgres://postgres:${pgPassword}@127.0.0.1:${port}/${dbName}`,
  };
}

async function withSeedTenantTx(pool, tenantId, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query('SET LOCAL synchronous_commit = off');
    const res = await fn(client);
    await client.query('COMMIT');
    return res;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function seedDataset(adminPool, totalFiles) {
  const startedAt = performance.now();
  const hotspotCount = Math.min(HOTSPOT_FILES_TARGET, totalFiles);
  const aiQueueCount = Math.min(AI_QUEUE_TARGET, totalFiles);

  console.log(
    `[bench-pg-1m] Seeding ${USERS_COUNT} users, ${GROUPS_COUNT} groups, ${FOLDERS_COUNT} folders, ${totalFiles.toLocaleString()} files (+${OTHER_TENANT_ID} 100 files)...`
  );

  // 1. Primary tenant core entities
  await withSeedTenantTx(adminPool, DEFAULT_TENANT_ID, async (client) => {
    await client.query(
      `INSERT INTO tenants (id, name, slug, storage_quota_bytes)
       VALUES ($1, 'Files Enterprise PG Benchmark', 'default-bench', 109951162777600)`,
      [DEFAULT_TENANT_ID]
    );
    await client.query(
      `INSERT INTO tenant_policies (
         tenant_id, enforce_company_only_links, require_watermark_confidential,
         max_link_expiration_days, trash_retention_days, ai_classification_mode, ai_auto_apply_threshold
       ) VALUES ($1, false, true, 30, 30, 'metadata_only', 0.90)`,
      [DEFAULT_TENANT_ID]
    );
    await client.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       SELECT
         'user-' || lpad(u::text, 6, '0'),
         $1,
         'user-' || lpad(u::text, 6, '0') || '@example.com',
         'Benchmark User ' || u::text,
         CASE WHEN u = 1 THEN 'sys_admin' WHEN u = 2 THEN 'sec_admin' ELSE 'member' END,
         'member',
         'active'
       FROM generate_series(1, $2) AS u`,
      [DEFAULT_TENANT_ID, USERS_COUNT]
    );
    await client.query(
      `INSERT INTO groups (id, tenant_id, name)
       SELECT
         'group-' || lpad(g::text, 6, '0'),
         $1,
         'Team-' || lpad(g::text, 2, '0')
       FROM generate_series(1, $2) AS g`,
      [DEFAULT_TENANT_ID, GROUPS_COUNT]
    );
    // user-000005 belongs to 5 groups (group-000001..000005)
    await client.query(
      `INSERT INTO group_members (tenant_id, group_id, user_id)
       SELECT $1, 'group-' || lpad(g::text, 6, '0'), 'user-000005'
       FROM generate_series(1, 5) AS g`,
      [DEFAULT_TENANT_ID]
    );
    // Remaining users belong to 2 deterministic groups
    await client.query(
      `INSERT INTO group_members (tenant_id, group_id, user_id)
       SELECT $1, 'group-' || lpad((((u - 1) % $3) + 1)::text, 6, '0'), 'user-' || lpad(u::text, 6, '0')
       FROM generate_series(1, $2) AS u
       WHERE u <> 5
       UNION ALL
       SELECT $1, 'group-' || lpad((((u + 7) % $3) + 1)::text, 6, '0'), 'user-' || lpad(u::text, 6, '0')
       FROM generate_series(1, $2) AS u
       WHERE u <> 5 AND (((u - 1) % $3) + 1) <> (((u + 7) % $3) + 1)
       ON CONFLICT DO NOTHING`,
      [DEFAULT_TENANT_ID, USERS_COUNT, GROUPS_COUNT]
    );
  });

  // 2. 30,000 folders (depth 0..5) + recursive closure table
  await withSeedTenantTx(adminPool, DEFAULT_TENANT_ID, async (client) => {
    // Deterministic depth 0 roots: folder-000001 (Hotspot-50K) and folder-000007..000105
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       VALUES ('folder-000001', $1, NULL, 'Hotspot-50K', 0, 1, 'confidential', 'user-000001')`,
      [DEFAULT_TENANT_ID]
    );
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         NULL,
         'Folder-' || lpad(f::text, 6, '0'),
         0,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(7, 105) AS f`,
      [DEFAULT_TENANT_ID]
    );
    // Deterministic 6-tier chain: folder-000001 -> 000002 -> 000003 -> 000004 -> 000005 -> 000006
    for (let f = 2; f <= 6; f += 1) {
      const id = `folder-${String(f).padStart(6, '0')}`;
      const parentId = `folder-${String(f - 1).padStart(6, '0')}`;
      await client.query(
        `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
         VALUES ($1, $2, $3, $4, $5, 1, 'confidential', 'user-000001')`,
        [id, DEFAULT_TENANT_ID, parentId, `Folder-${String(f).padStart(6, '0')}`, f - 1]
      );
    }
    // Depth 1: 106..1105 (parent in 7..105)
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         'folder-' || lpad((7 + ((f - 106) % 99))::text, 6, '0'),
         'Folder-' || lpad(f::text, 6, '0'),
         1,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(106, 1105) AS f`,
      [DEFAULT_TENANT_ID]
    );
    // Depth 2: 1106..5105 (parent in 106..1105)
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         'folder-' || lpad((106 + ((f - 1106) % 1000))::text, 6, '0'),
         'Folder-' || lpad(f::text, 6, '0'),
         2,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(1106, 5105) AS f`,
      [DEFAULT_TENANT_ID]
    );
    // Depth 3: 5106..13105 (parent in 1106..5105)
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         'folder-' || lpad((1106 + ((f - 5106) % 4000))::text, 6, '0'),
         'Folder-' || lpad(f::text, 6, '0'),
         3,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(5106, 13105) AS f`,
      [DEFAULT_TENANT_ID]
    );
    // Depth 4: 13106..21105 (parent in 5106..13105)
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         'folder-' || lpad((5106 + ((f - 13106) % 8000))::text, 6, '0'),
         'Folder-' || lpad(f::text, 6, '0'),
         4,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(13106, 21105) AS f`,
      [DEFAULT_TENANT_ID]
    );
    // Depth 5: 21106..30000 (parent in 13106..21105)
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       SELECT
         'folder-' || lpad(f::text, 6, '0'),
         $1,
         'folder-' || lpad((13106 + ((f - 21106) % 8000))::text, 6, '0'),
         'Folder-' || lpad(f::text, 6, '0'),
         5,
         1,
         CASE WHEN f % 10 = 0 THEN 'confidential' WHEN f % 5 = 0 THEN 'public' ELSE 'internal' END,
         'user-000001'
       FROM generate_series(21106, $2) AS f`,
      [DEFAULT_TENANT_ID, FOLDERS_COUNT]
    );

    // Populate complete folder_closures via WITH RECURSIVE
    await client.query(
      `WITH RECURSIVE tree AS (
         SELECT tenant_id, id AS ancestor_id, id AS descendant_id, 0 AS depth
           FROM folders
          WHERE tenant_id = $1
         UNION ALL
         SELECT t.tenant_id, t.ancestor_id, f.id AS descendant_id, t.depth + 1
           FROM tree t
           JOIN folders f
             ON f.tenant_id = t.tenant_id
            AND f.parent_id = t.descendant_id
          WHERE t.depth < 20
       )
       INSERT INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
       SELECT tenant_id, ancestor_id, descendant_id, depth
         FROM tree`,
      [DEFAULT_TENANT_ID]
    );

    // Deterministic RBAC grants
    await client.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES
         ('perm-0001', $1, 'folder', 'folder-000001', 'user',  'user-000001',  'owner',    'user-000001'),
         ('perm-0002', $1, 'folder', 'folder-000001', 'group', 'group-000001', 'viewer',   'user-000001'),
         ('perm-0003', $1, 'folder', 'folder-000003', 'group', 'group-000003', 'editor',   'user-000001'),
         ('perm-0004', $1, 'folder', 'folder-000006', 'group', 'group-000005', 'co_owner', 'user-000001')`,
      [DEFAULT_TENANT_ID]
    );
    await client.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       SELECT
         'perm-sub-' || f::text,
         $1,
         'folder',
         'folder-' || lpad(f::text, 6, '0'),
         'group',
         'group-000002',
         'viewer',
         'user-000001'
       FROM generate_series(7, 20) AS f`,
      [DEFAULT_TENANT_ID]
    );
  });

  // 3. Seed files in 200,000-row set-based chunks
  const aiStartIndex = totalFiles - aiQueueCount + 1;
  for (let offset = 1; offset <= totalFiles; offset += FILE_CHUNK_SIZE) {
    const end = Math.min(offset + FILE_CHUNK_SIZE - 1, totalFiles);
    await withSeedTenantTx(adminPool, DEFAULT_TENANT_ID, async (client) => {
      await client.query(
        `INSERT INTO files (
           id, tenant_id, folder_id, name, extension, mime_type, size_bytes,
           upload_state, classification, current_version_id, version,
           created_by, updated_by, created_at, updated_at
         )
         SELECT
           'file-' || lpad(i::text, 7, '0'),
           $1,
           CASE
             WHEN i <= $4 THEN 'folder-000001'
             ELSE 'folder-' || lpad((2 + ((i - $4 - 1) % ($5 - 1)))::text, 6, '0')
           END,
           CASE
             WHEN i <= $4 THEN 'hs-' || lpad(i::text, 6, '0') || '.' || ext.e
             WHEN (i % 10 = 0 AND i < $6) AND (i <= 2000 OR (i > 60000 AND i <= 65000))
               THEN 'roadmap-q4-' || lpad(i::text, 7, '0') || '.' || ext.e
             ELSE 'doc-' || lpad(i::text, 7, '0') || '.' || ext.e
           END,
           ext.e,
           CASE ext.e
             WHEN 'pdf' THEN 'application/pdf'
             WHEN 'docx' THEN 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
             ELSE 'text/plain'
           END,
           (4096 + (i % 65536))::bigint,
           'active',
           CASE
             WHEN i >= $6 THEN 'unset'
             WHEN i % 10 = 0 THEN 'confidential'
             WHEN i % 10 = 1 THEN 'unset'
             WHEN i % 10 IN (2, 3) THEN 'public'
             ELSE 'internal'
           END,
           'ver-' || lpad(i::text, 7, '0'),
           1,
           'user-000001',
           'user-000001',
           TIMESTAMPTZ '2026-11-01T00:00:00Z' + (i || ' seconds')::interval,
           TIMESTAMPTZ '2026-11-01T00:00:00Z' + (i || ' seconds')::interval
         FROM generate_series($2::int, $3::int) AS i
         CROSS JOIN LATERAL (
           SELECT CASE WHEN i % 3 = 0 THEN 'pdf' WHEN i % 3 = 1 THEN 'docx' ELSE 'txt' END AS e
         ) AS ext`,
        [DEFAULT_TENANT_ID, offset, end, hotspotCount, FOLDERS_COUNT, aiStartIndex]
      );
    });
    const pct = Math.round((end / totalFiles) * 100);
    const elapsedSec = ((performance.now() - startedAt) / 1000).toFixed(1);
    console.log(
      `[bench-pg-1m] Inserted ${end.toLocaleString()} / ${totalFiles.toLocaleString()} files (${pct}%, ${elapsedSec}s)`
    );
  }

  // 4. Seed pending AI classification suggestions referencing unset files
  await withSeedTenantTx(adminPool, DEFAULT_TENANT_ID, async (client) => {
    await client.query(
      `INSERT INTO ai_classification_suggestions (
         id, tenant_id, operation_id, file_id, file_version, suggested_label,
         confidence, reason, data_scope, destination_zone, route_id, model_name,
         status, requested_by, created_at
       )
       SELECT
         'aisug-' || lpad(s::text, 6, '0'),
         $1,
         'op-bench-' || lpad(s::text, 6, '0'),
         'file-' || lpad(($2 + s - 1)::text, 7, '0'),
         1,
         CASE WHEN s % 3 = 0 THEN 'confidential' WHEN s % 3 = 1 THEN 'internal' ELSE 'public' END,
         0.72 + ((s % 27)::double precision / 100.0),
         'Automated PG benchmark classification candidate',
         'confidential_local_only',
         'local_closed',
         'local-ollama-bench',
         'qwen2.5:14b-instruct',
         'pending_review',
         'user-000001',
         TIMESTAMPTZ '2026-12-01T00:00:00Z' + (s || ' seconds')::interval
       FROM generate_series(1, $3::int) AS s`,
      [DEFAULT_TENANT_ID, aiStartIndex, aiQueueCount]
    );
  });

  // 5. Secondary tenant for 1M-scale FORCE RLS cross-tenant isolation verification
  await withSeedTenantTx(adminPool, OTHER_TENANT_ID, async (client) => {
    await client.query(
      `INSERT INTO tenants (id, name, slug) VALUES ($1, 'Other Tenant', 'other-bench')`,
      [OTHER_TENANT_ID]
    );
    await client.query(
      `INSERT INTO users (id, tenant_id, email, display_name, role, user_type, status)
       VALUES ('other-user-1', $1, 'other@example.com', 'Other User', 'sys_admin', 'member', 'active')`,
      [OTHER_TENANT_ID]
    );
    await client.query(
      `INSERT INTO folders (id, tenant_id, parent_id, name, depth, version, classification, created_by)
       VALUES ('other-folder-1', $1, NULL, 'OtherRoot', 0, 1, 'confidential', 'other-user-1')`,
      [OTHER_TENANT_ID]
    );
    await client.query(
      `INSERT INTO folder_closures (tenant_id, ancestor_id, descendant_id, depth)
       VALUES ($1, 'other-folder-1', 'other-folder-1', 0)`,
      [OTHER_TENANT_ID]
    );
    await client.query(
      `INSERT INTO permissions (id, tenant_id, target_type, target_id, grantee_type, grantee_id, role, granted_by)
       VALUES ('other-perm-1', $1, 'folder', 'other-folder-1', 'user', 'other-user-1', 'owner', 'other-user-1')`,
      [OTHER_TENANT_ID]
    );
    await client.query(
      `INSERT INTO files (
         id, tenant_id, folder_id, name, extension, mime_type, size_bytes,
         upload_state, classification, current_version_id, version, created_by, updated_by
       )
       SELECT
         'other-file-' || lpad(i::text, 4, '0'),
         $1,
         'other-folder-1',
         'other-secret-' || lpad(i::text, 4, '0') || '.pdf',
         'pdf',
         'application/pdf',
         8192,
         'active',
         'confidential',
         'other-ver-' || lpad(i::text, 4, '0'),
         1,
         'other-user-1',
         'other-user-1'
       FROM generate_series(1, 100) AS i`,
      [OTHER_TENANT_ID]
    );
  });

  console.log('[bench-pg-1m] Running VACUUM ANALYZE on seeded tables...');
  for (const tbl of [
    'tenants',
    'users',
    'groups',
    'group_members',
    'folders',
    'folder_closures',
    'files',
    'permissions',
    'ai_classification_suggestions',
    'tenant_storage_stats',
  ]) {
    await adminPool.query(`VACUUM ANALYZE ${tbl}`);
  }

  const seedElapsedSec = Number(((performance.now() - startedAt) / 1000).toFixed(2));
  console.log(`[bench-pg-1m] Seed + VACUUM ANALYZE finished in ${seedElapsedSec}s.`);
  return { seedElapsedSec, hotspotCount, aiQueueCount };
}

async function measureFn(warmup, iterations, fn) {
  for (let w = 0; w < warmup; w += 1) {
    await fn();
  }
  const samples = [];
  let lastResult;
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    lastResult = await fn();
    samples.push(performance.now() - t0);
  }
  return { stats: summarizeLatencies(samples), lastResult };
}

async function runExplain(appPool, tenantId, sqlText, params = []) {
  const client = await appPool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const res = await client.query(`EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${sqlText}`, params);
    await client.query('COMMIT');
    return extractExplainMetrics(res.rows[0]?.['QUERY PLAN']);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

function buildAuthSql(userIdPlaceholder) {
  return `(
    (fl.folder_id IS NULL OR NOT EXISTS (
      SELECT 1 FROM folder_closures fc_del
      JOIN folders anc_del ON anc_del.tenant_id = fc_del.tenant_id AND anc_del.id = fc_del.ancestor_id
      WHERE fc_del.tenant_id = fl.tenant_id AND fc_del.descendant_id = fl.folder_id AND anc_del.deleted_at IS NOT NULL
    ))
    AND (
      EXISTS (
        SELECT 1 FROM permissions p
        WHERE p.tenant_id = fl.tenant_id AND p.target_type = 'file' AND p.target_id = fl.id
          AND p.role IN ('owner','co_owner','editor','viewer','previewer')
          AND ((p.grantee_type = 'user' AND p.grantee_id = ${userIdPlaceholder})
               OR (p.grantee_type = 'group' AND EXISTS (
                 SELECT 1 FROM group_members gm
                 WHERE gm.tenant_id = fl.tenant_id AND gm.group_id = p.grantee_id AND gm.user_id = ${userIdPlaceholder}
               )))
      )
      OR (
        fl.folder_id IS NOT NULL AND EXISTS (
          SELECT 1 FROM folder_closures fc
          JOIN folders anc ON anc.tenant_id = fc.tenant_id AND anc.id = fc.ancestor_id AND anc.deleted_at IS NULL
          JOIN permissions p ON p.tenant_id = fc.tenant_id AND p.target_type = 'folder' AND p.target_id = fc.ancestor_id
          WHERE fc.tenant_id = fl.tenant_id AND fc.descendant_id = fl.folder_id
            AND p.role IN ('owner','co_owner','editor','viewer_uploader','previewer_uploader','viewer','previewer')
            AND ((p.grantee_type = 'user' AND p.grantee_id = ${userIdPlaceholder})
                 OR (p.grantee_type = 'group' AND EXISTS (
                   SELECT 1 FROM group_members gm
                   WHERE gm.tenant_id = fc.tenant_id AND gm.group_id = p.grantee_id AND gm.user_id = ${userIdPlaceholder}
                 )))
        )
      )
    )
  )`;
}

async function main() {
  const totalFiles = parsePositiveIntArg(process.argv, '--files=', 1_000_000);
  const iterations = parsePositiveIntArg(process.argv, '--iterations=', 30);
  const jsonOut = parseArgValue(process.argv, '--json=', null);
  const warmup = 5;

  let ephemeral = null;
  const adminUrl = process.env.OLTP_PG_ADMIN_URL || (ephemeral = startEphemeralPostgres()).adminUrl;
  const appRole = 'files_app_bench';
  const appPassword = `app_${crypto.randomBytes(12).toString('hex')}`;

  let adminPool = null;
  let dbHandle = null;

  try {
    await waitForPgReady(adminUrl, 30_000);
    adminPool = new Pool({ connectionString: adminUrl, max: 4 });
    const pgVerRes = await adminPool.query('SHOW server_version');
    const pgVersion = pgVerRes.rows[0]?.server_version ?? 'unknown';

    console.log(`[bench-pg-1m] PostgreSQL ${pgVersion} ready (ephemeral=${Boolean(ephemeral)}).`);
    await runOltpMigrations(adminPool);
    await provisionAppRuntimeRole(adminPool, { roleName: appRole, password: appPassword });

    const seedInfo = await seedDataset(adminPool, totalFiles);
    const roleUrl = buildRoleUrl(adminUrl, appRole, appPassword);
    dbHandle = createOltpDb(roleUrl, { max: 8 });

    const user5 = { id: 'user-000005', tenantId: DEFAULT_TENANT_ID, status: 'active' };
    const user10 = { id: 'user-000010', tenantId: DEFAULT_TENANT_ID, status: 'active' };
    const otherUser = { id: 'other-user-1', tenantId: OTHER_TENANT_ID, status: 'active' };

    // Case 1: Hotspot 50K Keyset Page 250 (limit 50)
    const authzEpoch = await withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
      resolveAuthzEpoch(tx, DEFAULT_TENANT_ID, user5.id)
    );
    const page250Index = Math.min(12_500, Math.max(1, seedInfo.hotspotCount - 50));
    const page250Ext = page250Index % 3 === 0 ? 'pdf' : page250Index % 3 === 1 ? 'docx' : 'txt';
    const page250Cursor = {
      sortVal: `hs-${String(page250Index).padStart(6, '0')}.${page250Ext}`,
      id: `file-${String(page250Index).padStart(7, '0')}`,
      authzEpoch,
      sortBy: 'name',
      sortDir: 'asc',
    };

    const case1 = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          folderId: 'folder-000001',
          limit: 50,
          cursor: page250Cursor,
          sortBy: 'name',
          sortDir: 'asc',
        })
      )
    );
    const case1b = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          folderId: 'folder-000001',
          limit: 50,
          cursor: page250Cursor,
          sortBy: 'name',
          sortDir: 'asc',
          includeTotalCount: false,
        })
      )
    );
    const case1Explain = await runExplain(
      dbHandle.pool,
      DEFAULT_TENANT_ID,
      `SELECT fl.id, fl.name
         FROM files fl
        WHERE fl.tenant_id = $1
          AND fl.deleted_at IS NULL
          AND fl.upload_state = 'active'
          AND fl.folder_id = 'folder-000001'
          AND ${buildAuthSql('$2')}
          AND ((lower(fl.name) COLLATE "C", fl.id COLLATE "C") > ($3::text COLLATE "C", $4::text COLLATE "C"))
        ORDER BY lower(fl.name) COLLATE "C" ASC, fl.id COLLATE "C" ASC
        LIMIT 51`,
      [DEFAULT_TENANT_ID, user5.id, page250Cursor.sortVal, page250Cursor.id]
    );

    // Case 2: Closure Table 8-role RBAC (depth 6 x 5 groups)
    const case2 = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        resolveTargetAccess(tx, user5, 'folder', 'folder-000006')
      )
    );
    if (
      !case2.lastResult ||
      case2.lastResult.effectiveRole !== 'co_owner' ||
      !case2.lastResult.capabilities.includes('permission.manage') ||
      !case2.lastResult.capabilities.includes('item.edit_content')
    ) {
      throw new Error(
        `Case 2 RBAC assertion failed: ${JSON.stringify(case2.lastResult)}`
      );
    }

    // Case 3: Single-item vs List/Search/COUNT equivalence & FORCE RLS isolation
    const equivalenceResult = await withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, async (tx) => {
      const sampleUser5 = await listAndSearchAuthorizedFiles(tx, user5, {
        classification: 'confidential',
        limit: 50,
      });
      for (const item of sampleUser5.items) {
        const single = await resolveTargetAccess(tx, user5, 'file', item.id);
        if (!single || single.effectiveRole !== item.effectiveRole || !single.capabilities.includes('item.preview')) {
          throw new Error(`Equivalence mismatch for user5 file=${item.id}`);
        }
      }
      const sampleUser10 = await listAndSearchAuthorizedFiles(tx, user10, {
        limit: 50,
      });
      if (sampleUser10.totalCount !== 0 || sampleUser10.items.length !== 0) {
        throw new Error(`Expected restricted user10 to see 0 files, got ${sampleUser10.totalCount}`);
      }
      return {
        user5ConfidentialTotal: sampleUser5.totalCount,
        user5CheckedRows: sampleUser5.items.length,
        user10Total: sampleUser10.totalCount,
      };
    });

    const otherTenantCheck = await withTenantTransaction(dbHandle.db, OTHER_TENANT_ID, async (tx) => {
      const list = await listAndSearchAuthorizedFiles(tx, otherUser, { limit: 200 });
      if (list.totalCount !== 100 || list.items.length !== 100) {
        throw new Error(`FORCE RLS tenant-other expected 100 files, got ${list.totalCount}`);
      }
      return list.totalCount;
    });
    const noTenantRes = await dbHandle.pool.query('SELECT COUNT(*)::int AS cnt FROM files');
    const unsetTenantRows = noTenantRes.rows[0]?.cnt ?? -1;
    if (unsetTenantRows !== 0) {
      throw new Error(`FORCE RLS unset app.tenant_id expected 0 rows, got ${unsetTenantRows}`);
    }

    // Case 4: Classification filter (is:confidential + RBAC)
    const case4 = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          classification: 'confidential',
          limit: 50,
        })
      )
    );
    const case4b = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          classification: 'confidential',
          limit: 50,
          includeTotalCount: false,
        })
      )
    );
    const case4Explain = await runExplain(
      dbHandle.pool,
      DEFAULT_TENANT_ID,
      `SELECT fl.id, fl.name
         FROM files fl
        WHERE fl.tenant_id = $1
          AND fl.deleted_at IS NULL
          AND fl.upload_state = 'active'
          AND fl.classification = 'confidential'
          AND ${buildAuthSql('$2')}
        ORDER BY lower(fl.name) COLLATE "C" ASC, fl.id COLLATE "C" ASC
        LIMIT 51`,
      [DEFAULT_TENANT_ID, user5.id]
    );

    // Case 5a: Current search implementation (ILIKE + classification + RBAC)
    const case5a = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          query: 'roadmap-q4',
          classification: 'confidential',
          limit: 50,
        })
      )
    );
    const case5c = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          query: 'roadmap-q4',
          classification: 'confidential',
          limit: 50,
          includeTotalCount: false,
        })
      )
    );
    const case5d = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          query: 'doc',
          classification: 'confidential',
          limit: 50,
          includeTotalCount: false,
        })
      )
    );
    const case5e = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listAndSearchAuthorizedFiles(tx, user5, {
          query: 'nonexistent-q9',
          classification: 'confidential',
          limit: 50,
          includeTotalCount: false,
        })
      )
    );
    const case5aExplain = await (async () => {
      const client = await dbHandle.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [DEFAULT_TENANT_ID]);
        const candExplainRes = await client.query(
          `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
           SELECT file_id FROM public.search_tenant_file_ids_trgm($1, $2)`,
          ['roadmap-q4', 5001]
        );
        const candExplain = extractExplainMetrics(candExplainRes.rows[0]?.['QUERY PLAN']);
        const candRes = await client.query(
          'SELECT file_id FROM public.search_tenant_file_ids_trgm($1, $2)',
          ['roadmap-q4', 5001]
        );
        const candidateIds = candRes.rows.map((r) => r.file_id);
        const res = await client.query(
          `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
           SELECT fl.id, fl.name
             FROM files fl
            WHERE fl.tenant_id = $1
              AND fl.deleted_at IS NULL
              AND fl.upload_state = 'active'
              AND fl.classification = 'confidential'
              AND fl.id = ANY($3::text[])
              AND fl.name ILIKE '%roadmap-q4%' ESCAPE '\\'
              AND ${buildAuthSql('$2')}
            ORDER BY lower(fl.name) COLLATE "C" ASC, fl.id COLLATE "C" ASC
            LIMIT 51`,
          [DEFAULT_TENANT_ID, user5.id, candidateIds]
        );
        const outerExplain = extractExplainMetrics(res.rows[0]?.['QUERY PLAN']);
        await client.query('COMMIT');
        const totalExec = Number(
          ((candExplain.executionTimeMs ?? 0) + (outerExplain.executionTimeMs ?? 0)).toFixed(3)
        );
        const totalPlan = Number(
          ((candExplain.planningTimeMs ?? 0) + (outerExplain.planningTimeMs ?? 0)).toFixed(3)
        );
        const totalHit =
          (candExplain.sharedHitBlocks ?? 0) + (outerExplain.sharedHitBlocks ?? 0);
        const totalRead =
          (candExplain.sharedReadBlocks ?? 0) + (outerExplain.sharedReadBlocks ?? 0);
        return {
          ...outerExplain,
          planningTimeMs: totalPlan,
          executionTimeMs: totalExec,
          sharedHitBlocks: totalHit,
          sharedReadBlocks: totalRead,
          candidateExplain: candExplain,
          outerExplain,
          summary: `[cand exec=${candExplain.executionTimeMs}ms hit=${candExplain.sharedHitBlocks} | outer exec=${outerExplain.executionTimeMs}ms hit=${outerExplain.sharedHitBlocks}] ${outerExplain.summary}`,
        };
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
    })();

    // Case 5b: Comparative GIN FTS query using idx_files_name_tsv
    const case5bSql = `SELECT fl.id, fl.name
      FROM files fl
     WHERE fl.tenant_id = $1
       AND fl.deleted_at IS NULL
       AND fl.upload_state = 'active'
       AND fl.classification = 'confidential'
       AND to_tsvector('simple', coalesce(fl.name, '')) @@ plainto_tsquery('simple', 'roadmap-q4')
       AND ${buildAuthSql('$2')}
     ORDER BY lower(fl.name) COLLATE "C" ASC, fl.id COLLATE "C" ASC
     LIMIT 51`;
    const case5b = await measureFn(warmup, iterations, async () => {
      const client = await dbHandle.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [DEFAULT_TENANT_ID]);
        const r = await client.query(case5bSql, [DEFAULT_TENANT_ID, user5.id]);
        await client.query('COMMIT');
        return r.rows.length;
      } finally {
        client.release();
      }
    });
    const case5bExplain = await runExplain(dbHandle.pool, DEFAULT_TENANT_ID, case5bSql, [
      DEFAULT_TENANT_ID,
      user5.id,
    ]);

    // Case 6: AI pending suggestion queue
    const case6Sql = `SELECT id, file_id, suggested_label, confidence, created_at
      FROM ai_classification_suggestions
     WHERE tenant_id = $1
       AND status = 'pending_review'
     ORDER BY created_at DESC, id DESC
     LIMIT 50`;
    const case6 = await measureFn(warmup, iterations, async () => {
      const client = await dbHandle.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [DEFAULT_TENANT_ID]);
        const r = await client.query(case6Sql, [DEFAULT_TENANT_ID]);
        await client.query('COMMIT');
        return r.rows.length;
      } finally {
        client.release();
      }
    });
    const case6Explain = await runExplain(dbHandle.pool, DEFAULT_TENANT_ID, case6Sql, [
      DEFAULT_TENANT_ID,
    ]);

    // Case 7: Full-tenant classification storage aggregation baseline (Seq Scan)
    const case7Sql = `SELECT classification, COUNT(*)::bigint AS file_count, SUM(size_bytes)::bigint AS total_bytes
      FROM files
     WHERE tenant_id = $1
       AND deleted_at IS NULL
       AND upload_state = 'active'
     GROUP BY classification`;
    const case7 = await measureFn(2, Math.min(iterations, 10), async () => {
      const client = await dbHandle.pool.connect();
      try {
        await client.query('BEGIN');
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [DEFAULT_TENANT_ID]);
        const r = await client.query(case7Sql, [DEFAULT_TENANT_ID]);
        await client.query('COMMIT');
        return r.rows;
      } finally {
        client.release();
      }
    });
    const case7Explain = await runExplain(dbHandle.pool, DEFAULT_TENANT_ID, case7Sql, [
      DEFAULT_TENANT_ID,
    ]);

    // Case 7b: O(1) tenant_storage_stats lookup (0015_tenant_storage_stats)
    const case7bSql = `SELECT classification, active_file_count, active_bytes, trashed_file_count, trashed_bytes
      FROM tenant_storage_stats
     WHERE tenant_id = $1
     ORDER BY classification ASC`;
    const case7b = await measureFn(warmup, iterations, () =>
      withTenantTransaction(dbHandle.db, DEFAULT_TENANT_ID, (tx) =>
        listTenantClassificationStorageStatsInTx(tx, DEFAULT_TENANT_ID)
      )
    );
    const case7bExplain = await runExplain(dbHandle.pool, DEFAULT_TENANT_ID, case7bSql, [
      DEFAULT_TENANT_ID,
    ]);

    // Strict equivalence check between full 1M scan (Case 7) and O(1) counter (Case 7b)
    const case7LiveMap = new Map();
    for (const row of case7.lastResult) {
      case7LiveMap.set(row.classification, {
        activeFileCount: Number(row.file_count),
        activeBytes: Number(row.total_bytes),
      });
    }
    for (const bucket of case7b.lastResult) {
      const live = case7LiveMap.get(bucket.classification) ?? {
        activeFileCount: 0,
        activeBytes: 0,
      };
      if (
        bucket.activeFileCount !== live.activeFileCount ||
        bucket.activeBytes !== live.activeBytes ||
        bucket.trashedFileCount !== 0 ||
        bucket.trashedBytes !== 0
      ) {
        throw new Error(
          `Case 7b tenant_storage_stats mismatch for ${bucket.classification}: counter=${JSON.stringify(bucket)} live=${JSON.stringify(live)}`
        );
      }
    }
    const otherTenantStats = await withTenantTransaction(dbHandle.db, OTHER_TENANT_ID, (tx) =>
      listTenantClassificationStorageStatsInTx(tx, OTHER_TENANT_ID)
    );
    const otherConf = otherTenantStats.find((b) => b.classification === 'confidential');
    if (!otherConf || otherConf.activeFileCount !== 100 || otherConf.activeBytes !== 819_200) {
      throw new Error(
        `FORCE RLS tenant-other tenant_storage_stats expected 100 / 819200, got ${JSON.stringify(otherTenantStats)}`
      );
    }
    const noTenantStatsRes = await dbHandle.pool.query(
      'SELECT COUNT(*)::int AS cnt FROM tenant_storage_stats'
    );
    const unsetTenantStatsRows = noTenantStatsRes.rows[0]?.cnt ?? -1;
    if (unsetTenantStatsRows !== 0) {
      throw new Error(
        `FORCE RLS unset app.tenant_id tenant_storage_stats expected 0 rows, got ${unsetTenantStatsRows}`
      );
    }

    const cases = [
      {
        id: 'case1_hotspot_keyset_p250',
        label: 'Case 1: Hotspot 50K Keyset P250 (COUNT+API)',
        rowsReturned: case1.lastResult.items.length,
        totalCount: case1.lastResult.totalCount,
        ...case1.stats,
        explain: case1Explain,
      },
      {
        id: 'case1b_hotspot_keyset_p250_nocount',
        label: 'Case 1b: Hotspot 50K Keyset P250 (BFF no-COUNT)',
        rowsReturned: case1b.lastResult.items.length,
        totalCount: case1b.lastResult.totalCount,
        ...case1b.stats,
        explain: case1Explain,
      },
      {
        id: 'case2_closure_rbac_depth6',
        label: 'Case 2: Closure 8-Role RBAC Depth 6 (API)',
        rowsReturned: 1,
        effectiveRole: case2.lastResult.effectiveRole,
        ...case2.stats,
        explain: null,
      },
      {
        id: 'case4_classification_filter',
        label: 'Case 4: is:confidential + RBAC (COUNT+API)',
        rowsReturned: case4.lastResult.items.length,
        totalCount: case4.lastResult.totalCount,
        ...case4.stats,
        explain: case4Explain,
      },
      {
        id: 'case4b_classification_filter_nocount',
        label: 'Case 4b: is:confidential + RBAC (BFF no-COUNT)',
        rowsReturned: case4b.lastResult.items.length,
        totalCount: case4b.lastResult.totalCount,
        ...case4b.stats,
        explain: case4Explain,
      },
      {
        id: 'case5a_search_ilike',
        label: 'Case 5a: Search roadmap-q4 ILIKE (COUNT+API)',
        rowsReturned: case5a.lastResult.items.length,
        totalCount: case5a.lastResult.totalCount,
        ...case5a.stats,
        explain: case5aExplain,
      },
      {
        id: 'case5c_search_ilike_nocount',
        label: 'Case 5c: Search roadmap-q4 ILIKE (BFF no-COUNT)',
        rowsReturned: case5c.lastResult.items.length,
        totalCount: case5c.lastResult.totalCount,
        ...case5c.stats,
        explain: case5aExplain,
      },
      {
        id: 'case5d_search_broad_fallback',
        label: 'Case 5d: Broad search doc >5K fallback (BFF)',
        rowsReturned: case5d.lastResult.items.length,
        totalCount: case5d.lastResult.totalCount,
        ...case5d.stats,
        explain: null,
      },
      {
        id: 'case5e_search_zero_short_circuit',
        label: 'Case 5e: Zero-match nonexistent-q9 (BFF)',
        rowsReturned: case5e.lastResult.items.length,
        totalCount: case5e.lastResult.totalCount,
        ...case5e.stats,
        explain: null,
      },
      {
        id: 'case5b_search_gin_fts',
        label: 'Case 5b: Search roadmap-q4 GIN FTS + RBAC (SQL)',
        rowsReturned: case5b.lastResult,
        ...case5b.stats,
        explain: case5bExplain,
      },
      {
        id: 'case6_ai_pending_queue',
        label: 'Case 6: AI Pending Queue (SQL)',
        rowsReturned: case6.lastResult,
        ...case6.stats,
        explain: case6Explain,
      },
      {
        id: 'case7_storage_agg',
        label: 'Case 7: Classification Aggregation (SQL baseline)',
        rowsReturned: case7.lastResult.length,
        ...case7.stats,
        explain: case7Explain,
      },
      {
        id: 'case7b_storage_stats_o1',
        label: 'Case 7b: tenant_storage_stats O(1) (API)',
        rowsReturned: case7b.lastResult.length,
        ...case7b.stats,
        explain: case7bExplain,
      },
    ];

    const report = {
      timestamp: new Date().toISOString(),
      environment: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        totalMemGiB: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
        postgresVersion: pgVersion,
        ephemeralDocker: Boolean(ephemeral),
      },
      dataset: {
        users: USERS_COUNT,
        groups: GROUPS_COUNT,
        folders: FOLDERS_COUNT,
        files: totalFiles,
        hotspotFiles: seedInfo.hotspotCount,
        aiSuggestions: seedInfo.aiQueueCount,
        otherTenantFiles: 100,
        seedElapsedSec: seedInfo.seedElapsedSec,
      },
      correctness: {
        equivalence: equivalenceResult,
        rlsOtherTenantCount: otherTenantCheck,
        rlsUnsetTenantRows: unsetTenantRows,
        storageStatsMatch: 'EXACT',
        storageStatsOtherTenantConf: otherConf,
        storageStatsUnsetTenantRows: unsetTenantStatsRows,
        case2EffectiveRole: case2.lastResult.effectiveRole,
        status: 'PASS',
      },
      cases,
    };

    console.log('\n[bench-pg-1m] === PostgreSQL 18 1M Benchmark Results ===');
    console.table(
      cases.map((c) => ({
        case: c.label,
        rows: c.rowsReturned,
        p50Ms: c.p50Ms,
        p95Ms: c.p95Ms,
        maxMs: c.maxMs,
        explainExecMs: c.explain?.executionTimeMs ?? 'n/a',
        indexes: c.explain?.indexNames?.join(', ') || 'n/a',
      }))
    );
    console.log('\n[bench-pg-1m] === Correctness & FORCE RLS ===');
    console.log(JSON.stringify(report.correctness, null, 2));
    console.log('\n[bench-pg-1m] === EXPLAIN (ANALYZE, BUFFERS) Summaries ===');
    for (const c of cases) {
      if (c.explain) {
        console.log(
          `- ${c.label}: exec=${c.explain.executionTimeMs}ms plan=${c.explain.planningTimeMs}ms hit=${c.explain.sharedHitBlocks} read=${c.explain.sharedReadBlocks} | ${c.explain.summary}`
        );
      }
    }

    if (jsonOut) {
      fs.mkdirSync(path.dirname(path.resolve(jsonOut)), { recursive: true });
      fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(report, null, 2) + '\n', 'utf8');
      console.log(`[bench-pg-1m] Wrote JSON report to ${path.resolve(jsonOut)}`);
    }
  } finally {
    if (dbHandle) await dbHandle.close().catch(() => {});
    if (adminPool) await adminPool.end().catch(() => {});
    if (ephemeral) {
      runCmd('docker', ['rm', '-fv', ephemeral.containerName]);
    }
  }
}

main().catch((err) => {
  console.error('[bench-pg-1m] Fatal error:', err);
  process.exit(1);
});
