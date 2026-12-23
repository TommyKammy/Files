# Runbook: Enterprise OLTP Backup / PITR & Large-Scale Performance Benchmark (`AC-25` / `OPS-02`)

本ドキュメントは `apps/api-oltp`（PostgreSQL 18 + FORCE RLS + Kysely）および Rust `files-sync` における物理バックアップ・WAL アーカイブ・PITR（Point-In-Time Recovery）復旧手順と、Mac Studio 上で取得した **100 万ファイル規模のベースライン実測結果**・確認されたインデックス改善項目を記録する。

> [!NOTE]
> すべての実測値は **合成データ・ローカル隔離環境（Colima Docker `postgres:18-alpine` / ローカル loopback `FsSyncObjectStore`）** で計測したものである。本番マネージド PostgreSQL / リモート HTTPS S3・R2 / 広域ネットワークでの性能・RTO/RPO 保証とは区別して扱うこと。

---

## 1. 実行コマンド

ルート（`/Users/tsinfra/Dev/Files`）から実行できる検証コマンド（要 Docker / Colima、`@files/api-oltp` ビルド済み）。

```bash
# 事前ビルド
pnpm --filter @files/api-oltp build

# 1. PostgreSQL 18 100万ファイルシード + 7 ケースベンチマーク
pnpm oltp:bench:1m
# 任意の件数・反復回数・JSON出力
pnpm --filter @files/api-oltp bench:1m --files=1000000 --iterations=30 --json=pg-1m-report.json

# 2. Rust files-sync (--release) スループット・Peak RSS ベンチマーク
pnpm oltp:bench:sync
# JSON出力・再ビルド指定
pnpm --filter @files/api-oltp bench:sync --json=sync-bench-report.json

# 3. PostgreSQL 18 物理バックアップ + WAL アーカイブ + PITR 復元ドリル
pnpm oltp:drill:pitr
# JSON出力
pnpm --filter @files/api-oltp drill:pitr --json=pitr-report.json
```

関連スクリプト:
- [bench-pg-1m.mjs](../../apps/api-oltp/scripts/bench-pg-1m.mjs)
- [bench-files-sync.mjs](../../apps/api-oltp/scripts/bench-files-sync.mjs)
- [drill-pg-pitr.mjs](../../apps/api-oltp/scripts/drill-pg-pitr.mjs)
- [bench-utils.mjs](../../apps/api-oltp/scripts/lib/bench-utils.mjs)

---

## 2. 計測環境（2026-12-21 実測）

- ホスト: Apple Silicon Mac Studio（`darwin/arm64`）
- Node.js: `v26.13.0`（`@files/api-oltp` 対象は Node.js `>=22.15.0`）
- PostgreSQL: `18.7`（`postgres:18-alpine`、Colima Docker 隔離コンテナ、`shared_buffers=512MB`, `work_mem=32MB`, `maintenance_work_mem=256MB`）
- Rust 同期バイナリ: `services/content-engine/target/release/files-sync`（`--release --locked`、3.4 MiB）
- ストレージ（`files-sync` 計測時）: ローカル loopback `FsSyncObjectStore`（`chunk_size=1048576`）

---

## 3. PostgreSQL 18 100 万ファイル ベンチマーク実測（`AC-20` / `AC-25`）

### 3.1 データセット & 正しさ検証

- 構成: `tenant-default`（1,000 ユーザー / 50 グループ / 30,000 フォルダ depth 0..5 / **1,000,000 アクティブファイル** / 5,000 `ai_classification_suggestions`）＋ `tenant-other`（1 ユーザー / 1 フォルダ / 100 ファイル）
- シード + `VACUUM ANALYZE` 所要時間: **`24.29s`**（`generate_series` + `WITH RECURSIVE` closure 構築）
- 反復回数: warmup `5` / 計測 `30`（Case 7 集計のみ `10`）
- **正しさ・`FORCE RLS` 検証結果: 全項目 `PASS`**
  - Case 2 (`user-000005` × `folder-000006` depth 6 × 5 groups): `effectiveRole = "co_owner"`、`permission.manage` / `item.edit_content` 保有確認
  - 単体 vs 一覧同値性: `user-000005` `confidential` 一覧 50 件すべて `resolveTargetAccess` と完全一致（総件数 `19,172`）、制限ユーザー `user-000010` は `0` 件
  - `FORCE RLS`: `tenant-other` は正確に `100` 件、`app.tenant_id` 未設定クエリは `0` 件

### 3.2 レイテンシ・`EXPLAIN (ANALYZE, BUFFERS)` 実測表

| ケース | 返却行数 | p50 (ms) | p95 (ms) | max (ms) | EXPLAIN exec (ms) | 主な利用インデックス |
|---|---:|---:|---:|---:|---:|---|
| Case 1: Hotspot 50K Keyset Page 250 (API) | 50 | 973.027 | 999.853 | 1004.160 | 390.800 | `idx_files_keyset`, `folder_closures_pkey`, `idx_permissions_target`, `idx_group_members_user`, `folders_pkey` |
| Case 2: Closure 8-Role RBAC Depth 6 (API) | 1 | 4.155 | 5.147 | 5.208 | n/a | (single-target API) |
| Case 4: `is:confidential` + RBAC (API) | 50 | 1217.478 | 1282.122 | 1282.501 | 521.170 | `folder_closures_pkey`, `idx_permissions_target`, `idx_group_members_user`, `folders_pkey`（`files` は `Seq Scan`） |
| Case 5a: Search `roadmap-q4` `ILIKE` + RBAC (API) | 50 | 1154.942 | 1205.090 | 1231.035 | 441.650 | `idx_folder_closures_desc`, `folders_tenant_id_id_key`, `idx_permissions_target`, `idx_group_members_user`（`files` は `Seq Scan`） |
| Case 5b: Search `roadmap-q4` GIN FTS + RBAC (SQL 比較) | 0 | 441.625 | 461.100 | 469.649 | 450.394 | `files` は `Seq Scan`（下記注記参照） |
| Case 6: AI Pending Queue (SQL) | 50 | 2.867 | 3.207 | 3.310 | 1.656 | なし（`Seq Scan on ai_classification_suggestions` 5,000 行） |
| Case 7: Classification Aggregation (SQL) | 4 | 94.430 | 108.734 | 108.734 | 122.635 | なし（Parallel `Seq Scan` 3 workers） |

### 3.3 実測で特定したボトルネックと次期最適化バックログ（本 PR は計測のみ・スキーマ変更なし）

> [!IMPORTANT]
> 本 PR（`1 Issue = 1 delta`）ではスキーマ変更を混ぜず、以下の実測知見を次 Issue（PG インデックス最適化マイグレーション `0011`）の根拠として記録する。

1. **Collation 不一致による `idx_files_keyset` の Sort 落ち（最重要 / Case 1）**
   - `0001_oltp_core_and_rls.ts` の `idx_files_keyset` は `(tenant_id, folder_id, lower(name) ASC, id ASC)` で作成されているが、`authorization-repository.ts` のクエリは `ORDER BY lower(fl.name) COLLATE "C" ASC, fl.id COLLATE "C" ASC` を指定している。
   - その結果、EXPLAIN で `Index Scan using idx_files_keyset (rows=37500) -> Sort` となり、早期 `LIMIT 51` 打ち切りが効かず list 単体で `390.8 ms`、`COUNT(*)` を含む API 全体で `p95 = 999.85 ms` になっている。
   - **推奨策**: `idx_files_keyset` に `COLLATE "C"` を揃える、およびページネーション時の `COUNT(*)` の任意化／最適化。
2. **`classification` フィルタ用部分インデックス不在（Case 4）**
   - `files` 100 万行に対して `Seq Scan`（`141,463` shared buffer hits）が発生し、`p95 = 1,282.12 ms`。
   - **推奨策**: `(tenant_id, classification, lower(name) COLLATE "C", id COLLATE "C") WHERE deleted_at IS NULL AND upload_state = 'active'` の部分インデックス追加。
3. **検索 `ILIKE` の `Seq Scan` および `simple` FTS トークナイザの仕様差（Case 5a / 5b）**
   - Case 5a（現行 `ILIKE '%roadmap-q4%'`）は `files` 全件 `Seq Scan` で `p95 = 1,205.09 ms`。
   - Case 5b（比較用 `plainto_tsquery('simple', 'roadmap-q4')`）で `0` 行となったのは、`simple` 辞書が `roadmap-q4-0000010.pdf` を複合語/拡張子付きトークンとして扱うため完全一致せず、かつ `Seq Scan` が選択されたためである。
   - **推奨策**: `pg_trgm` GIN インデックス（`ILIKE '%term%'` の高速化）または日本語対応トークナイザ（PGroonga 等）＋前方一致 `to_tsquery` 設計の評価。
4. **AI 承認待ちキュー（Case 6） & 区分別集計（Case 7）**
   - Case 6 は 5,000 行規模で `p95 = 3.21 ms` と高速だが、将来件数増に備えて `(tenant_id, created_at DESC, id DESC) WHERE status = 'pending_review'` の部分インデックスを推奨。
   - Case 7 は 100 万行でも Parallel `Seq Scan` で `p95 = 108.73 ms`。1,000 万行級へ拡大する際は D1 同様の O(1) `tenant_storage_stats` カウンタ導入を推奨。

### 3.4 Migration `0011_scale_indexes` + `includeTotalCount: false` 適用後 Before/After 実測比較

2026-12-21 Mac Studio 実測（同一 `postgres:18-alpine` 18.7 / 1,000,000 アクティブファイル / warmup 5・計測 30。`test:pg:docker` **12 ファイル / 51 テスト PASS**、`FORCE RLS` 36 テーブル維持）。シード + `VACUUM ANALYZE` 所要時間は `24.29s` → `33.48s`（7 インデックス + `pg_trgm` GIN 構築分）。

| ケース | Before p95 (ms) | After p95 (ms) | Before → After EXPLAIN exec (ms) | 倍率 (p95 / EXPLAIN) | 主な利用インデックス（After） |
|---|---:|---:|---:|---:|---|
| Case 1: Hotspot 50K Keyset P250 (`COUNT+API`) | 999.853 | **358.520** | 390.800 → **12.192** | **2.8x / 32.1x** | `idx_files_keyset_c`, `idx_folders_deleted` |
| Case 1b: Hotspot 50K Keyset P250 (`BFF no-COUNT`) | (999.853) | **17.568** | 390.800 → **12.192** | **56.9x / 32.1x** | `idx_files_keyset_c`, `idx_folders_deleted`（p50 `13.901 ms`） |
| Case 2: Closure 8-Role RBAC Depth 6 (API) | 5.147 | 5.192 | n/a | 1.0x | (single-target API, `co_owner` 維持) |
| Case 4: `is:confidential` + RBAC (`COUNT+API`) | 1282.122 | **444.871** | 521.170 → **6.489** | **2.9x / 80.3x** | `idx_files_classification_keyset_c`, `idx_folders_deleted` |
| Case 4b: `is:confidential` + RBAC (`BFF no-COUNT`) | (1282.122) | **14.151** | 521.170 → **6.489** | **90.6x / 80.3x** | `idx_files_classification_keyset_c`, `idx_folders_deleted`（p50 `12.264 ms`） |
| Case 5a: Search `roadmap-q4` `ILIKE` (`COUNT+API`) | 1205.090 | 1106.495 | 441.650 → 424.816 | 1.1x / 1.0x | `idx_files_classification_keyset_c`（下記残課題参照） |
| Case 5c: Search `roadmap-q4` `ILIKE` (`BFF no-COUNT`) | (1205.090) | 695.616 | 441.650 → 424.816 | 1.7x / 1.0x | `idx_files_classification_keyset_c`（下記残課題参照） |
| Case 5b: Search `roadmap-q4` GIN FTS (SQL 比較) | 461.100 | 475.974 | 450.394 → 419.916 | 1.0x / 1.1x | `idx_files_classification_keyset_c`（0 件） |
| Case 6: AI Pending Queue (SQL) | 3.207 | **2.006** | 1.656 → **0.036** | **1.6x / 46.0x** | `idx_ai_suggestions_pending_queue`（hit `179 → 5`） |
| Case 7: Classification Aggregation (SQL) | 108.734 | 110.454 | 122.635 → 121.830 | 1.0x | Parallel `Seq Scan`（変化なし） |

**解消済み / 残課題**:
- **解消済み**: Case 1（`idx_files_keyset_c` + `idx_folders_deleted` により `Sort` 完全消滅、Web BFF p95 `17.57 ms`）、Case 4（`idx_files_classification_keyset_c` により 1M 行 `Seq Scan` 消滅、Web BFF p95 `14.15 ms`）、Case 6（`idx_ai_suggestions_pending_queue` により `EXPLAIN 0.036 ms`）。
- **残課題（次期改善候補）**:
  - **Case 5（低選択率 `ILIKE` + `is:confidential` + `ORDER BY ... LIMIT 51`）**: PostgreSQL プランナが `idx_files_name_trgm`（`pg_trgm` GIN）ではなく `idx_files_classification_keyset_c` による `LIMIT 51` 早期終了を過大評価して選択しているため、10 万件の `confidential` 行走査が残り `EXPLAIN 424.82 ms` / `BFF p95 695.62 ms` に留まった（→ **下記 §3.5 / Migration `0012` で解消済み**）。
  - **Case 7（全件区分集計）**: 1,000 万行級に向けて D1 同様の O(1) `tenant_storage_stats` カウンタ導入を検討（→ **下記 §3.6 / Migration `0015` で解消済み**）。

### 3.5 Migration `0012_trgm_search_definer` 適用後 Case 5 検索 Before/After 実測比較

- **根本原因（PostgreSQL 18.7 実測）**: `texticlike`（`ILIKE`）・`textlike`（`LIKE`）・`ts_match_vq`（`@@`）・`arraycontains`（`@>`）はいずれも `proleakproof = false` であるため、`FORCE ROW LEVEL SECURITY` 下では `NOBYPASSRLS` 実行ロールから `pg_trgm` GIN インデックスへの pushdown がブロックされていた。
- **解決方式（信頼境界維持）**: 既存の `files_outbox_backlog_owner`（`0004`）・`files_auth_lookup_owner`（`0010`）と同じパターンで、**列単位 `SELECT` のみを持つ最小権限 `NOLOGIN NOSUPERUSER BYPASSRLS` ロール `files_search_index_owner`** を新設し、`app.tenant_id` 固定・3 文字以上必須・`chr(92)` エスケープ・有界 `LIMIT`（上限 10,000）の fail-closed `SECURITY DEFINER` 候補 ID 検索関数（`search_tenant_file_ids_trgm` / `search_tenant_folder_ids_trgm`）＋複合 `btree_gin` + `pg_trgm` インデックス（`(tenant_id, name gin_trgm_ops)`）を導入。外側クエリで `FORCE RLS`・`queryFilter`・Closure Table 8-role ACL をすべて再適用するため `AC-09` 同値性は 100% 維持される（`test:pg:docker` **12 ファイル / 52 テスト PASS**）。
- **1,000,000 ファイル実測結果（2026-12-21 / `postgres:18-alpine` 18.7 / シード `37.02s` / warmup 5・計測 30）**:

| ケース | PR #34 Baseline p95 | After `0011` p95 | **After `0012` p95 (p50)** | EXPLAIN exec（候補＋外側合算） | 倍率 (Baseline 比) |
|---|---:|---:|---:|---:|---:|
| **Case 5a: `roadmap-q4` `ILIKE` (`COUNT+API`)** | 1205.090 ms | 1106.495 ms | **37.685 ms** (31.758) | 441.65 → **16.627 ms**（候補 `0.645` + 外側 `15.982`） | **32.0x (EXPLAIN 26.6x)** |
| **Case 5c: `roadmap-q4` `ILIKE` (`BFF no-COUNT`)** | (1205.090 ms) | 695.616 ms | **22.381 ms** (18.043) | 441.65 → **16.627 ms**（候補 `0.645` + 外側 `15.982`） | **53.8x (`0011` 比 31.1x)** |
| **Case 5d: Broad search `doc` (`>5K` fallback, BFF)** | n/a | n/a | **83.672 ms** (55.436) | n/a | フォールバック動作確認 |
| **Case 5e: Zero-match `nonexistent-q9` (short-circuit, BFF)** | n/a | n/a | **2.107 ms** (1.867) | n/a | 短絡 `0` 件即返却 |

- **バッファ内訳（Case 5a/5c）**: 候補検索 `shared hit=168` + 外側 `shared hit=4,781` = 合算 `4,949`（`read=0`）。
- **その他主要ケース維持確認**: Case 1b p95 `18.482 ms`（EXPLAIN `9.621 ms`）、Case 4b p95 `14.323 ms`（EXPLAIN `6.459 ms`）、Case 6 AI Queue p95 `1.957 ms`（EXPLAIN `0.035 ms`, hit `5`）、Case 2 Depth 6 p95 `4.209 ms`（`co_owner`、`FORCE RLS` & 単体/一覧同値性全 `PASS`）。
- **ロールバック**: `0012_trgm_search_definer.ts` の `down()` は関数 2 個・複合 GIN インデックス 2 個のみを削除し、共有拡張（`pg_trgm`, `btree_gin`）および既存テーブル/`0011` インデックスを保持する。

### 3.6 Migration `0015_tenant_storage_stats` 適用後 Case 7 O(1) 集計 Before/After 実測比較

- **概要（PR #40 / `6467302`）**: `tenant_storage_stats (tenant_id, classification, active_file_count, active_bytes, trashed_file_count, trashed_bytes, updated_at)` を新設（`0001`〜`0015` 計 15 本、`FORCE RLS` **40 → 41 テーブル**）。遷移テーブルトリガ（`files` は `pg_advisory_xact_lock_shared`、メタデータのみ UPDATE はノーロック；`folders.deleted_at` 切替と管理者 `POST /v1/oltp/storage/stats/reconcile` は `pg_advisory_xact_lock`、いずれも `ORDER BY tenant_id ASC`）と `propagate_folder_trash_before_delete()`（`ON DELETE CASCADE` 前伝播）で O(1) 整合維持する（`test:pg:docker` **14 ファイル / 68 テスト PASS**）。
- **1,000,000 ファイル実測結果（2026-12-24 / `postgres:18-alpine` 18.7 / シード `38.22s` / 正しさ & `FORCE RLS` 全 `PASS`）**:

| ケース | p50 (ms) | p95 (ms) | EXPLAIN exec (ms) | shared hit | 倍率 (p95 / EXPLAIN) |
|---|---:|---:|---:|---:|---:|
| **Case 7: Classification Aggregation (Parallel `Seq Scan` baseline)** | 93.939 | 110.851 | 120.312 | 27,796 | 1.0x / 1.0x |
| **Case 7b: O(1) `tenant_storage_stats` API (`GET /v1/oltp/storage/stats`)** | **1.434** | **1.706** | **0.010** | **1** | **65.0x / 12,031x** |

- **正しさ & `FORCE RLS` 隔離**: `storageStatsMatch: "EXACT"`、`trashed === 0`、`storageStatsOtherTenantConf: { activeFileCount: 100, activeBytes: 819200, trashedFileCount: 0, trashedBytes: 0 }`、`storageStatsUnsetTenantRows: 0`（`status: "PASS"`）。
- **その他主要ケース維持確認**: Case 1b p95 `17.841 ms`、Case 4b p95 `13.912 ms`、Case 5a p95 `39.197 ms`、Case 5c p95 `22.820 ms`、Case 6 p95 `1.749 ms`。
- **ロールバック**: `0015_tenant_storage_stats.ts` の `down()` は設置したトリガ・トリガ関数・`tenant_storage_stats` テーブルのみを削除し、既存テーブルや `0001`〜`0014` のデータを保持する。

---

## 4. Rust `files-sync` (`--release`) スループット & Peak RSS 実測

| ワークロード | 所要時間 (ms) | スループット (MiB/s) | files/s | Client Peak RSS (MiB) | Server RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| A: Large Upload (8 × 8 MiB = 64 MiB) | 984.99 | 64.98 | 8.12 | 19.75 | 163.04 |
| A: Large No-op Resync | 174.18 | n/a | 45.93 | 4.89 | 163.07 |
| A: Large Download (8 × 8 MiB = 64 MiB) | 670.98 | 95.38 | 11.92 | 22.39 | 169.56 |
| B: Small Upload (500 × 16 KiB ≈ 7.81 MiB, c=8) | 18405.40 | 0.42 | 27.17 | 6.45 | 215.38 |
| B: Small No-op Resync (c=8) | 70.82 | n/a | 7060.15 | 5.63 | 215.41 |
| B: Small Download (500 × 16 KiB, c=8) | 9328.12 | 0.84 | 53.60 | 7.05 | 181.53 |
| C: Delta Push (25 / 500 変更) | 1135.49 | 0.34 | 22.02 | 6.39 | 181.57 |
| C: Delta Pull (25 / 500 変更) | 536.36 | 0.73 | 46.61 | 6.22 | 181.60 |

- **SHA-256 整合性検証**: 全ファイル（大容量 8 本・小容量 500 本・差分 25 本）完全一致 **`PASS`**。
- **メモリ特性**: クライアント Peak RSS は大容量 64 MiB 転送でも **22.39 MiB**、小容量 500 ファイルでは **6〜7 MiB**、No-op 再同期は **4.89〜5.63 MiB**（500 ファイル **70.82 ms**）と非常に軽量。
- **所見**: 小容量 500 ファイルの初回アップロード（`27.17 files/s`）はファイルごとの `init` → `chunk` → `complete` + DB トランザクション往復が支配的。将来バッチ化または HTTP keep-alive/パイプライン最適化の余地あり。

---

## 5. PostgreSQL 18 物理バックアップ & PITR 復元手順・ドリル実績

### 5.1 標準運用 SOP（物理バックアップ・WAL アーカイブ・PITR）

1. **必須パラメータ（Primary PostgreSQL 18）**:
   - `wal_level = replica`
   - `archive_mode = on`
   - `archive_command`: 既存ファイル上書きを拒否する冪等コマンド（例: `test ! -f /wal_archive/%f && cp %p /wal_archive/%f`、本番は S3/R2 等の不変オブジェクトストア向け wal-g / pgBackRest 等を推奨）
   - `archive_timeout`（目標 RPO に応じて設定、例: 60s〜300s）
2. **定期ベースバックアップ取得**:
   - `pg_basebackup -U <backup_role> -D <backup_dir> -Ft -z -X none`（または `-X stream`）
   - 取得前後に `CHECKPOINT` とバックアップ完了時刻・LSN・チェックサムを記録する。
3. **障害時の PITR 復元手順**:
   - 対象リカバリポイント（`recovery_target_time` または `recovery_target_name`）を PO と合意し、新規隔離データディレクトリへベースバックアップを展開する。
   - `pg_wal/archive_status` を確保し、`recovery.signal` を作成する。
   - `postgresql.auto.conf` に `restore_command`、`recovery_target_name`（または `recovery_target_time`）、`recovery_target_action = 'promote'`、`archive_mode = 'off'`（検証昇格時）を追記して起動する。
   - `SELECT pg_is_in_recovery()` が `false` に遷移したことを確認後、**必ず以下チェックリストを実施してからトラフィックを切り替える**。
4. **復旧後必須検証チェックリスト（`SEC-01` / `DAT-02`）**:
   - [ ] `pg_class` 上の `public` テナントテーブル全件（現行 `36` テーブル）で `relrowsecurity = true AND relforcerowsecurity = true` が維持されていること。
   - [ ] 実行ロール（例: `files_app`）が `rolsuper = false AND rolbypassrls = false` であること。
   - [ ] `app.tenant_id` 未設定クエリが `0` 行であること。
   - [ ] テナント A からテナント B のデータが `0` 行であること。
   - [ ] 災害前の最新コミット済み業務データ・`audit_logs`・`outbox_events` が残存し、誤操作データが除外されていること。

### 5.2 ドリル実測結果（2026-12-21 / `drill-pg-pitr.mjs`）

| 項目 | 実測値 / 結果 |
|---|---|
| PostgreSQL バージョン | `18.7`（`postgres:18-alpine`） |
| 対象リストアポイント | `ac25_before_disaster`（LSN `0/40016D0`、`2026-12-21 04:48:22.508533+00`） |
| 物理ベースバックアップサイズ / 時間 | `4.24 MiB`（`4,441,886 bytes`） / `1,448.86 ms` |
| アーカイブ済み WAL セグメント数 | `6` |
| **実測 RTO（展開 → リプレイ → promote）** | **`1.05 s`**（`1,052.24 ms`） |
| **実測 RPO（リストアポイント前コミット損失）** | **`0` トランザクション** |
| 災害前ベースデータ (`pre-backup-doc.pdf`) | `PASS`（存在確認） |
| ベース後・災害前 WAL リプレイ (`post-backup-critical.pdf`) | `PASS`（復元確認） |
| 災害後データ除外 (`after-disaster-marker.pdf`) | `PASS`（非存在確認） |
| `audit_logs` / `outbox_events` 整合 | `PASS` |
| `FORCE RLS`（36 テーブル）・最小権限ロール・テナント隔離 | `PASS` |

---

## 6. 残余リスク・未検証範囲

- 本ベンチマーク・PITR ドリルはローカル Docker ボリューム・小容量 DB（ベースバックアップ `4.24 MiB`）で実施しており、**100TB ストレージ・大規模 PG（数十〜数百 GB DB）での実際の物理復元 RTO・ネットワーク帯域は本番同等 Staging 環境で再計測が必要**である。
- 本番向け外部サービス実接続（リモート HTTPS R2/S3、実 Okta/Entra ID、実 LLM/Ollama）および任意 Issue 2.5（Tenant-Scoped CAS）は別 Issue として管理する。
