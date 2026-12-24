# Project Profile — Files（Composable Architecture Standard v0.1）

- Project / owner: `Files`（Box 代替エンタープライズファイル共有・ガバナンス基盤） / PO
- Baseline commit / date: `8d3772728f3d27c345632f410ac0df766cb46e1e`（`main`） / `2026-12-24`
- Product scope / user groups / data classifications:
  - 対象規模目標: 100TB / 1,000 ユーザー規模、日本語 UI・IME 対応・キーボードファースト操作（[PRODUCT.md](../PRODUCT.md)）
  - 主体種別（[apps/api/src/types/api.ts](../apps/api/src/types/api.ts)）: `UserRole`（`sys_admin | sec_admin | member`）、`UserType`（`member | guest`）、`AdminCapability`（15 種）、`ResourceRole`（8 種非全順序モデル: `owner | co_owner | editor | viewer_uploader | previewer_uploader | viewer | previewer | uploader`）
  - 機密区分（`ClassificationLabel`）: `unset | confidential | internal | public`
- Development status:
  - 現行 Edge 実装（`apps/api` + `apps/web`: Cloudflare Workers + D1 + R2 + DO + Queues + Next.js）: `existing / coexisting`（Phase 1 Rust Content Engine アダプタ接続済み、カットオーバー完了まで維持）
  - **Phase 0〜Phase 4（バックエンド・Rust 7 クレート・Composable 4 部品統合・独立レビュー追補 PR #6〜#22）**: `completed`（CI `content-engine-ci.yml` + `oltp-ci.yml` 実 PG + FORCE RLS + 実 Rust バイナリ E2E で検証済み）
  - **Phase 5（PR #24〜#42: S3/R2 SigV4・`objectKey` ストリーミング・AI 送信ガード・OIDC/SCIM・`apps/web` OLTP BFF 切替・`<timeline-kit>`/`<nobita-editor>`/Draflow 承認 UI + 独立レビュー追補 PR #32/#33 + `AC-25` ローカル 1M/`files-sync`/PITR 実測 PR #34 + `0011_scale_indexes` & `includeTotalCount: false` PR #35 + `0012_trgm_search_definer` Case 5 `pg_trgm` 最適化 PR #36 + 隔離 Docker `ssojet/mock-idp` OIDC/SCIM 5 スイート結合検証 PR #37 + `0013_scim_user_name_fields` SCIM `name` 永続化・返却 PR #38 + `0014_tenant_scoped_cas` Tenant-Scoped CAS・Legal Hold / Retention・2 フェーズ GC PR #39 + `0015_tenant_storage_stats` O(1) 区分別集計カウンタ・Reconcile API PR #40 + `@accesskit/*` 5 パッケージ `v0.1.0` 更新 PR #41 + GitHub Issue #1 `0016_api_tokens` フォルダー・操作別 API トークン＋AccessKit `v0.1.0` 管理面統合＋Rust Gateway `apiTokenId` 再認可 PR #42）**: `in progress`（残: GitHub Issue #2〜#5、Staging 規模 PITR・実外部接続検証、必要に応じた API トークン/CAS/Legal Hold Web UI・フォルダ一括完全削除 API）
- Local verification environment（2026-12-24 実測）:
  - Apple Silicon Mac Studio / Node `v26.13.0`（`@files/api-oltp` 対象は Node `>=22.15.0`）、pnpm `10.34.9`、rustc `1.97.1`、cargo `1.97.1`、Docker `28.4.0`（Colima `aarch64` 稼働中）
  - CI（GitHub Actions **4 ジョブ全緑**）: `content-engine-ci.yml`（`rust-content-engine`, `control-plane-adapter`）、`oltp-ci.yml`（`oltp-pg-foundation`: 実 PostgreSQL 18 + FORCE RLS + `files-content-engine` / `files-data-plane-gateway` / `files-sync` 実バイナリ + SigV4 S3 E2E、**`oltp-web-e2e`**: 本番ビルド + 厳格 per-request nonce CSP Chromium E2E 11/11）

---

## 1. Deployment profiles

| Profile | 適用機能 / 対象環境 | 実行版 / DB / driver / 外部サービス | 対応・未検証 |
|---|---|---|---|
| **Enterprise OLTP（目標主軸 / ADR-0001）** | `apps/api-oltp` Control Plane API + Web BFF（Closure ACL・TimelineKit・AccessKit・Retraced/OTel・Nobita Notes・Draflow Workflows・Delivery Ticket・Sync API・S3/R2 SigV4・AI Egress Guard・OIDC/SCIM・Tenant CAS / Legal Hold / Retention / 2 フェーズ GC・O(1) `tenant_storage_stats`・フォルダー/操作別 API トークン `0016_api_tokens`） | Node.js `>=22.15.0`（ESM/pnpm）、PostgreSQL 18 + FORCE RLS（42 テーブル）+ Kysely `0.29.9`、`pg-boss 12.42.1`/Outbox、`Retraced`、`OpenTelemetry`、Rust `files-content-engine` / `data-plane-gateway` | **Implemented & CI-verified**（PR #12〜#42。`0001`〜`0016` PG マイグレーション、単体 16 ファイル/70 テスト、実 PG 統合 15 ファイル/75 テスト、`@files/web` 単体 358 テスト、CI 本番ビルド厳格 nonce CSP Chromium E2E 11/11、ローカル 1M PG ベンチ [Case 1b `17.84ms` / Case 4b `13.91ms` / Case 5c `22.82ms` / Case 7b `1.71ms` EXPLAIN `0.010ms`] & PITR ドリル、隔離 Docker `ssojet/mock-idp` Okta/Entra 5 スイート検証 [SCIM Conformance `23/24 PASS`]、Tenant-Scoped CAS・Legal Hold/Retention・2 フェーズ GC、O(1) `tenant_storage_stats`、`@accesskit/*` 5 パッケージ `v0.1.0` 更新、Issue #1 `0016_api_tokens` 7 スコープ・デフォルト拒否ゲート・`FOR SHARE` 直列化・Rust Gateway `apiTokenId` 再認可完了）。**未了**: Issue #2〜#5、Staging 規模 PITR・実外部サービス接続（R2/S3・Okta/Entra・LLM/Ollama）・必要に応じた Web UI |
| **Edge（現行既存 / 移行まで共存）** | 既存の `apps/api` + `apps/web`（OpenNext） | Cloudflare Workers（`compatibility_date: 2026-11-01`）、D1（SQLite 方言）、R2、Durable Objects（`TenantSyncHub`, `FileLockHub`）、Queues（`max_batch_size: 2`）、Workers AI / ローカル LLM、Phase 1 Rust Content Engine アダプタ | **Existing / Coexisting**（PR #10/#11 にて Rust Content Engine 接続・fail-closed DLP/ZIP 隔離済み） |
| **Standalone / Native Client（Phase 4〜5）** | `files-sync` CLI / デスクトップ同期エージェント、`files-data-plane-gateway` | Rust ネイティブバイナリ（`services/content-engine/crates/files-sync`, `data-plane-gateway`, `object-store`） | **Implemented & CI-verified**（PR #20〜#22, #24, #34, #42。実バイナリ ↔ `api-oltp` ↔ PG 18 FORCE RLS + SigV4 S3 E2E、API トークン `api_token_id` 検証＆再認可転送 E2E、ローカル `--release` ベンチ `64.98 / 95.38 MiB/s`・Peak RSS `19.75〜22.39 MiB` 完了）。**未了**: リモート HTTPS S3/R2 接続・広域網実測 |

---

## 2. 責務・正本・信頼境界

| データ / 操作 | 正本・責任者 | 認可強制点・更新の確定点 | 派生 / 公開契約 |
|---|---|---|---|
| フォルダ階層・ファイルメタデータ・Closure ACL | `Files` Control Plane DB（目標: PostgreSQL、現行: D1） | `authorization.ts` / `capabilities.ts` の 8-role capability + `path` トラバース判定を全入口 PEP で強制。重要更新は DB トランザクション内で確定 | 検索索引（FTS）、パンくずリスト、フロントエンド DTO（許可リスト投影対象） |
| オブジェクト実体 bytes・バージョン・Tenant CAS | S3 互換 / Cloudflare R2 + DB の `file_objects` / `storage_blobs` / `storage_blob_deletions`（`0014_tenant_scoped_cas.ts`） / `tenant_storage_stats`（`0015_tenant_storage_stats.ts`） | アップロード完了・復元・完全削除（Legal Hold / Retention 検証・`ref_count` 減算・tombstone 永続化・直接権限削除時 `authz_epoch` 更新）の確定点は Control Plane DB トランザクション。`(tenant_id, sha256)` 厳格分離・2 フェーズ `pg-boss` GC（`policy: 'stately'`）・署名付き URL / Data Plane 配送前に期限・対象版を強制。`tenant_storage_stats` は遷移テーブルトリガ（共有/排他アドバイザリロック規約）＋管理者 reconcile API で O(1) 整合維持 | サムネイル、ZIP アーカイブ、抽出テキスト、区分別ストレージ集計（`byClassification`） |
| Identity・Session・API Token・SCIM | ホストセッション DB / IdP（OIDC）/ SCIM 2.0（`apps/api-oltp` `0010`/`0013`/`0016`、`apps/api` 共存） | `requireWebSession` / `/v1/oltp/*` Bearer `fls_` fail-closed 認証 / `scimAuthMiddleware` / `lookup_api_token_by_hash`（`SECURITY DEFINER`） / AccessKit `v0.1.0` `api_token`（`hardProhibitedFields: ['tokenHash']`・owner 限定 `rotate`・`guest` 拒否） / `FOR SHARE` ライブ再検証。`userType === 'guest'` は内部向け経路から隔離 | `AuthUser` / `IdentityContext` / `ApiTokenDto` |
| 会話コメント・利用者 Timeline | `item_comments` + 独立した利用者向け活動投影（`apps/api-oltp` `0002_timeline_projections.ts`、`@timelinekit/core 0.4.0`） | ホストが対象アイテム現在アクセス権・`accessVersion`・cursor・永続冪等性キーを強制（PR #13 にて `OBS-01` 解消）。`apps/web` `<timeline-kit>` 実ブラウザ統合 E2E 完了（PR #29） | `TimelineKit` 向け公開 DTO（レガシー `apps/api` 側のカットオーバーは Phase 5） |
| 監査イベント・長期保全 | 発生時はホスト DB トランザクション内の Outbox / `audit_logs` → 配送先 `Retraced`（`0004_audit_observability.ts`） | 業務 commit と同一原子性境界（Outbox）で永続記録。不変監査スコープ・容量超過時書き込み停止（`AUDIT_CAPACITY_HALT`）を強制（PR #15/#21） | `Retraced` 保管イベント。`audit_logs` を利用者 Timeline に流用しない |
| ガバナンス承認・自動化ワークフロー | 業務状態はホスト DB、ワークフロー実行/待機は `Draflow`（`0006_draflow_governance_workflows.ts`） | ホスト Use Case が実行主体・認可・対象版束縛・承認証跡を検証し業務 commit を確定。予約タグ `'quarantined'` を拒否（PR #18/#19/#22）。`/admin/governance` UI・Web BFF・401/403 即時消去 E2E 完了（PR #31） | 承認タスク DTO / 実行ログ |
| ネイティブ文書（Files Notes） | ホスト DB 上の文書 ID・版（`0005_files_notes.ts`）、編集形式は `@nobita/core 0.1.0` JSON | ホストが所属・権限・版競合・添付アップロード認可・監査を所有。バイナリ同期対象から `.nobita.json` を除外（PR #17/#19/#21）。`<nobita-editor>` Web BFF・FS 添付・IME/競合 E2E 完了（PR #30） | `Nobita` 文書 DTO |
| コンテンツ解析・ZIP 生成・DLP スキャン | **Rust `files-content-engine`（ADR-0002 / PR #7〜#11）** | Control Plane から事前認可済みコンテキストを受け取り、`not-required / advisory / required` プロファイルに従って検査・変換。`required` 失敗時は配送 0、`inputSha256` 検証強制 | 封印済み ZIP / 抽出テキスト抜粋 / マッチ件数・ルール名のみの証拠（生 PII 出力・ログ禁止） |
| Data Plane 配送・同期クライアント | **Rust `data-plane-gateway` / `files-sync`（PR #20〜#22）** | HMAC 配送チケット（TTL クランプ・Bearer ヘッダ限定）＋直前再認可＋`authzEpoch` 検証＋`confidential` の `preview`/`download` 両方動的透かし＋`files-sync` 非 racy `mtime_ms` バインディング・失効/404 パージ | 検査済み bytes / 動的透かし付き PDF / チャンク差分同期 |

- **入口一覧**:
  - 現行 Edge（`apps/api/src/index.ts`）: HTTP REST（`/api/*`, `/auth/*`, `/api/s/*`, `/api/fr/*`, `/api/storage/*`）、WOPI Host（`/wopi/*`）、SCIM 2.0（`/scim/v2/*`）、Durable Objects（`TenantSyncHub`, `FileLockHub`）、Queue Consumer（`classification-consumer`）、Cron（`maintenance-cron`）。
  - Enterprise OLTP（`apps/api-oltp/src/app.ts`, `src/web-bff-routes.ts`）: `/v1/oltp/*`（Folders / Files / Versions / Timeline / AccessKit Governance / Notes / Draflow / Delivery Ticket & Internal Reauthorize / Sync API / AI Governance / API Tokens / Admin SCIM Tokens / Legal Holds & Retention Policies / Storage CAS Duplicates・Stats・`POST /v1/oltp/storage/stats/reconcile`・GC）、OIDC & Session（`/auth/login`, `/auth/callback`, `/auth/logout`, `/api/auth/me`, `/v1/oltp/auth/me`）、SCIM 2.0（`/scim/v2/*`）、Web BFF（`/api/*` 含む `/api/api-tokens*`, `/api/files/:fileId/versions`）、`GET /health`。
  - Rust（`services/content-engine/crates/*`）: `server`（`/health`, `/v1/zip`, `/v1/extract`, `/v1/dlp/scan`）、`data-plane-gateway`（`/health`, `GET /v1/delivery` Bearer）、`files-sync` CLI（`sync`, `watch`, `status`）。
- **解消済み信頼境界（PR #13/#16/#19/#22/#32/#33/#39）**: `api-oltp` 側のコメント再認可・`audit_logs` 直接返却廃止・ゲスト管理者隔離・削除済み祖先 ACL・予約タグ `'quarantined'` 拒否・DLP ルール変更時 `authz_epoch` 更新・同期 `bootstrap`/`delta`/`initSyncUpload` 列挙防止に加え、PR #32（試行単位ステージング・最後の有効 `owner` 保護・OIDC/SCIM/AI/BFF/Rust 境界ハードニング）、PR #33（`apps/web` 世代フェンシング・IDB/sessionStorage 実消去・厳格 per-request nonce CSP 下 Chromium E2E）、および **PR #39（Tenant-Scoped CAS 分離・`filePreviewAuthorizedSql` 取得前認可重複一覧・Legal Hold/Retention 完全削除 & 移動/分類離脱ガード・2 フェーズ GC・直接権限削除時 `authz_epoch` 更新）** を実装・CI 検証済み。レガシー `apps/api` のカットオーバー完了までは併用管理する。

---

## 3. OSS 採用と保守

### 採用済み（現行リポジトリ）
| OSS / 部品 | 採用版（`package.json` 実測） | 用途 / 保証範囲 | 代替・更新・責任者 |
|---|---|---|---|
| `hono` | `^4.13.18` | API ルーティング / ミドルウェア | Node.js LTS アダプタでも継続採用（ADR-0001） |
| `next` / `react` / `react-dom` | `16.4.6` / `^19.3.1` | Web UI | 継続。UI 部品は Web Components 統合可 |
| `pdfjs-dist` | `^4.8.0` | クライアント側 PDF プレビュー | サーバー側テキスト抽出は Rust へ分離検討 |
| `aws4fetch` | `^1.0.20` | S3/R2 署名 | Node 環境では AWS SDK v3 等と比較評価 |
| `wrangler` / `@opennextjs/cloudflare` | `^4.162.0` / `1.20.17` | 現行 Edge 開発・ビルド | Enterprise OLTP 移行完了後に廃止または Edge Profile 限定維持 |

### 採用・統合済み（Phase 1〜4 / `apps/api-oltp/package.json`・`services/content-engine/` 実測）
| OSS / 自作部品 | 採用版 / 状態 | 用途 / 適用境界 | 検証 / 残確認事項 |
|---|---|---|---|
| Rust `files-content-engine` / `data-plane-gateway` / `files-sync` / `files-object-store` | `services/content-engine`（8 クレート、`sbom.cdx.json` 99 コンポーネント） | ZIP(DEFLATE)・OOXML/PDF 抽出・線形時間 DLP・`objectKey` ストリーミング・SigV4 S3/FS 抽象・再認可ゲートウェイ（`api_token_id` 転送）・差分同期 CLI | 23 スイート / 146 テスト・7 JSON Schema・`cargo audit` CI 済み（PR #7〜#11, #20〜#22, #24, #42）。実リモート HTTPS S3/R2・大規模ベンチは残課題 |
| `kysely` + `pg` + `pg-boss` + `@hono/node-server` | `0.29.9` / `8.23.1` / `12.42.1` / `2.1.13` | PostgreSQL クエリビルダー・Transactional Outbox / Job・Node.js HTTP | CI 実 PG + FORCE RLS 検証済み（PR #12〜#22） |
| `Retraced` 連携 + `OpenTelemetry` | `@opentelemetry/api 1.10.0`, `sdk-* 3.2.0`, `exporter-*-otlp-http 0.303.0` | 監査 Outbox パブリッシャ / テレメトリー（業務認可と独立） | PR #15 / #19 / #21 にて PG・単体検証済み |
| `TimelineKit` | `@timelinekit/core 0.4.0`（`vendor/timelinekit/`） | コメント・活動投影 Controller / DTO | API/PG 統合済み（PR #13）・`apps/web` `<timeline-kit>` Chromium E2E 完了（PR #29） |
| `AccessKit` | `@accesskit/* 0.1.0`（`vendor/accesskit/` 5 パッケージ、`v0.1.0` / `e323125` Developer Preview・MIT） | 平坦管理認可・`protector-json`・`enforcement`（AND 合成） | API/PG 統合済み（PR #14/#16）・PR #41 にて `v0.1.0` 更新・PR #42 にて `api_token` 管理リソース（`eqPrincipalId`・owner 限定 `api_token_rotate`・`tokenHash` 秘匿）統合済み |
| `Nobita` | `@nobita/core 0.1.0`（`vendor/nobita/`） | 軽量ネイティブ文書（Files Notes） | API/PG 統合済み（PR #17/#19）・`apps/web` `<nobita-editor>` Chromium E2E 完了（PR #30） |
| `Draflow` | `@draflow/* 0.1.0`（`vendor/draflow/` 6 パッケージ） | ルール評価・承認・自動化ワークフロー | API/PG 統合済み（PR #18/#19/#22）・`/admin/governance` Chromium E2E 完了（PR #31） |

---

## 4. Fit & Gap（現行 `Files` 対 Composable Architecture Standard v0.1）

| 標準ID | 現行根拠・PR 実績 | 判定 | 受入ID / ADR / Phase | 優先度 |
|---|---|---|---|---|
| `ARC-01` / `ARC-03` | `apps/api-oltp` で Repository / Domain / Route 層を分離し、Web BFF 切替・Chromium E2E を完了（PR #12〜#28）。レガシー `apps/api` は最終切替まで共存 | **Implemented (`api-oltp` + Web BFF)** | `AC-01`, `AC-03` / ADR-0001 / Phase 2 完了・Phase 5 PR #27/#28 | High |
| `ARC-02` / `ARC-05` | Rust `services/content-engine` 8 クレート分離完了（PR #7〜#11, #20〜#22, #24） | **Compliant** | `AC-02` / ADR-0002, ADR-0003 / Phase 1・4・5 PR #24 | High |
| `ARC-08` | 契約 JSON Schema 7 件・上限値・プロファイルを明文化 | **Compliant** | `AC-03` / Phase 0・1 完了 | High |
| `DAT-01` / `DAT-02` | `apps/api-oltp`（PG 18 + FORCE RLS 42 テーブル + Kysely、`0001`〜`0016`）完了（PR #12〜#42） | **Implemented (`api-oltp`)** | `AC-20`, `AC-21` / ADR-0001 / Phase 2・5 完了 | High |
| `DAT-03` / `DAT-04` | Transactional Outbox + `pg-boss` + 冪等 `operationId` + `AUDIT_CAPACITY_HALT` + `upload-complete` ロールバック補償 + BFF ロック順序統一 + Tenant CAS `storage_blobs` / `storage_blob_deletions` 2 フェーズ GC（`policy: 'stately'`, 継続ジョブ永続化）+ `tenant_storage_stats` 遷移テーブルトリガ（共有/排他アドバイザリロック規約）& `POST /v1/oltp/storage/stats/reconcile`（`BigInt` 厳密比較・`AuditCapacityExceededError` 503 維持）（PR #12, #15, #21, #27, #28, #39, #40） | **Compliant** | `AC-22`, `AC-23`, `AC-24` / ADR-0001 / Phase 2・5 完了 | High |
| `DAT-05` / `DAT-06` | SigV4 S3/R2 アダプタ（PR #24）、ローカル PG 18.7 1M ベンチ・`files-sync` ベンチ・PITR ドリル（RTO `1.05〜3.32s` / RPO `0`）完了（PR #34）、`0011_scale_indexes` で Case 1b `17.57ms` / Case 4b `14.15ms` 達成（PR #35）、`0012_trgm_search_definer` で Case 5a `37.69ms` / Case 5c `22.38ms` 解消済み（PR #36）、`0014_tenant_scoped_cas` Tenant-Scoped CAS・Legal Hold/Retention・2 フェーズ GC 完了（PR #39）、`0015_tenant_storage_stats` で Case 7b **`1.706ms` p95 / EXPLAIN `0.010ms`**（65.0x / 12,031x）達成（PR #40）。Staging 規模 PITR・実リモート R2/S3 接続が未実施 | **Needs Validation (Staging/External)** | `AC-24`, `AC-25` / Phase 5 PR #34〜#36, #39, #40・残課題 | Medium |
| `SEC-01`〜`SEC-08` | Closure ACL 同値性（PR #12）、コメント再認可（PR #13）、AccessKit AND 合成 & stale epoch & ゲスト隔離（PR #14/#16）、Sync/Gateway 再認可・列挙防止（PR #20〜#22）、削除済み祖先 404・`uploader` delta 隔離・`authzEpoch` 再取得（PR #27/#28）、最後の有効 `owner` 保護・`upload-put` 試行単位ステージング・BFF/Rust 境界ハードニング（PR #32）、Tenant CAS 厳格テナント分離・重複一覧事前認可・Legal Hold/Retention 完全削除 & 移動/分類離脱ガード・直接権限削除時 `authz_epoch` 更新（PR #39）、フォルダー/操作別 API トークン `0016_api_tokens`（7 スコープ・5 重 AND・`sync_upload_sessions.api_token_id` 束縛・`FOR SHARE` 失効直列化・Rust Gateway `api_token_id` 再認可、PR #42） | **Compliant (`api-oltp`)** | `AC-04`〜`AC-13` / ADR-0003 / Phase 2・4・5 完了 | High |
| `SEC-09` / `SEC-13` / `SEC-14` | `api-oltp` OIDC PKCE / サーバーセッション / SCIM 2.0 移植・`SECURITY DEFINER` 前段ルックアップ完了（PR #26）、`/auth/callback`・Cookie/CSRF/SCIM ハードニング（PR #32）、SCIM 停止/ログアウト後 `sessionStorage` + IDB 実消去検証（PR #33）、**隔離 Docker `ssojet/mock-idp` Okta/Entra 5 スイート結合検証（12/12 Fault・Entra `xms_edov`/`objectId` 要件実測確認、PR #37）**、**`0013_scim_user_name_fields` SCIM `name.givenName`/`familyName` 永続化・返却 & Conformance `23/24 PASS`（PR #38）**。実 Okta/Entra ID クラウドテナント接続・Secrets ローテーション検査が残課題 | **Implemented (`api-oltp` / `mock-idp` 検証済み)** | `AC-14`, `AC-19` / Phase 5 PR #26/#32/#33/#37/#38 | Medium |
| `SEC-10` / `SEC-11` / `SEC-12` | Rust 線形時間 DLP（4 MiB 日本語・`regex` 単一正本）・DEFLATE ZIP・`required` fail-closed・PDF 動的透かし（`download` 強制）完了（PR #8〜#11, #20〜#22, #24）、S3 Range GET HTTP 200 有界プレフィックス読込・Rust 境界ハードニング（PR #32） | **Compliant** | `AC-15`, `AC-16`, `AC-18`, `AC-19` / ADR-0002 / Phase 1・4・5 完了 | **Highest** |
| `OBS-01` / `OBS-02` / `OBS-03` | `activity_events` 投影分離（PR #13）＋ `Retraced` Outbox パブリッシャ・`OpenTelemetry` 機密属性除去（PR #15/#19/#21/#26/#39/#40/#42: Legal Hold/Retention/CAS 監査イベント・`storage.stats_reconciled` `'u'` マッピング・`api_token` CRUD/denied 監査＆裸 `fls_` マスク・ルートテンプレート追加） | **Compliant (`api-oltp`)** | `AC-26`, `AC-27`, `AC-28` / ADR-0003 / Phase 2・5 完了 | High |
| `OPS-01` / `OPS-02` | Content Engine / Data Plane 停止時の fail-closed 隔離・Runbook 整備（PR #10, #20）、ローカル PG 18.7 物理バックアップ/PITR 復元ドリル & Runbook `oltp-backup-pitr-and-benchmark.md` 完了（PR #34）。本番 SLO・Staging 規模復元訓練は Phase 5 残課題 | **Minor Adjustment** | `AC-25`, `AC-29`, `AC-42` / Phase 1・4・5 PR #34 | Medium |
| `AI-01` / `AI-02` / `AI-03` | `api-oltp` 外部モデル送信禁止ガード・`local_closed -> external_cloud` フォールバック禁止・`0009_ai_governance`（FORCE RLS）完了（PR #25）、AI ガード追補ハードニング（PR #32）。実外部 LLM / Ollama 接続確認は残課題 | **Implemented (`api-oltp` / Mock 検証)** | `AC-17`, `AC-30`, `AC-31`, `AC-32` / Phase 5 PR #25/#32 | Medium |
| `UI-01` / `UI-02` | Web BFF 切替・`sync-store` `authzEpoch`/`pendingRebootstrap`・`<timeline-kit>`（PR #29）・`<nobita-editor>`（PR #30）・Draflow `/admin/governance` 承認 UI（PR #31）に加え、PR #33（`H-13` 世代フェンシング＆IDB 実消去、`M-5` UI 競合ガード＆フォーカス/可視復帰再検証＆401/403/404 破棄、`H-14` 本番ビルド + `'unsafe-eval'` なし厳格 per-request nonce CSP）を CI `oltp-web-e2e` Chromium E2E **11/11 PASS**（0 `securitypolicyviolation`）で検証済み | **Compliant (`apps/web` ↔ `api-oltp` CI 本番ビルド厳格 CSP E2E 11/11)** | `AC-34`〜`AC-38`, `AC-41` / ADR-0003 / Phase 5 PR #27〜#33 完了 | Medium |
| `ENG-01`〜`ENG-05` | `content-engine-ci.yml`（`rust-content-engine`, `control-plane-adapter`）+ `oltp-ci.yml`（`oltp-pg-foundation`, **`oltp-web-e2e`** 本番ビルド厳格 CSP Chromium E2E — **4 ジョブ全緑**）、CycloneDX 1.5 SBOM（99 件）、SPDX 許可リスト、`cargo audit`、7 JSON Schema、`AC-25` 実行可能ベンチ/PITR スイート & Runbook（PR #34）、隔離 Docker `ssojet/mock-idp` 結合検証ハーネス & Runbook `oltp-mock-idp-verification.md`（PR #37/#38）、ADR 運用整備済み | **Compliant** | `AC-25`, `AC-38`〜`AC-41` / Phase 0〜5 完了 | Medium |

---

## 5. 例外・移行計画

- **完了済みマイルストーン（Phase 0〜4 / PR #6〜#22、Phase 5 / PR #24〜#42）**:
  - Rust `files-content-engine`（PR #7〜#11）、Enterprise OLTP Control Plane `apps/api-oltp` + `TimelineKit` / `AccessKit` / `Retraced` / `OTel`（PR #12〜#16）、`Nobita` & `Draflow` 統合（PR #17〜#19）、Rust `data-plane-gateway` & `files-sync` + ハードニング（PR #20〜#22）まで完了。
  - Phase 5 では、実 S3/R2 SigV4 アダプタ & `objectKey` ストリーミング（PR #24）、AI 外部送信禁止ガード（PR #25）、OIDC PKCE / SCIM 2.0（PR #26）、`apps/web` → `apps/api-oltp` Web BFF 接続切替 & Chromium Playwright E2E（PR #27）+ P2 追補（PR #28）、`<timeline-kit>`（PR #29）・`<nobita-editor>`（PR #30）・Draflow `/admin/governance` 承認 UI（PR #31）、独立レビュー追補 PR #32（`e651f59`）・PR #33（`9c5f574`）、**`AC-25` ローカル 1M/`files-sync`/PG 18 PITR ドリル & Runbook（PR #34 / `b5eff95`）**、**Migration `0011_scale_indexes` & Web BFF `includeTotalCount: false` + 1M Before/After 実測（PR #35 / `d71d86d`）**、**Migration `0012_trgm_search_definer` & FORCE RLS 下 `pg_trgm` 候補 ID ルックアップ + 1M Case 5 再実測（PR #36 / `595165f`: Case 5a `37.69ms` / Case 5c `22.38ms`）**、**隔離 Docker `ssojet/mock-idp` OIDC/SCIM 5 スイート結合検証ハーネス & Runbook（PR #37 / `1f2608e`）**、**Migration `0013_scim_user_name_fields` & SCIM `name.givenName`/`familyName` 永続化・返却（PR #38 / `0a69b59`: Okta/Entra Conformance `23/24 PASS`）**、**Migration `0014_tenant_scoped_cas` Tenant-Scoped CAS・Legal Hold / Retention 保護・2 フェーズ GC（PR #39 / `97850a3`: `FORCE RLS` 40 テーブル・単体 15/63・PG 13/61・Codex `has_any_findings: false`）**、**Migration `0015_tenant_storage_stats` O(1) 区分別集計カウンタ・Reconcile API（PR #40 / `6467302`: `FORCE RLS` 41 テーブル・単体 15/63・PG 14/68・Case 7b `1.706ms` p95 / EXPLAIN `0.010ms`・Codex `has_any_findings: false`）**、**`@accesskit/*` 5 パッケージ `v0.1.0` 更新（PR #41 / `f19bedb`: `e323125`・単体 15/64・PG 14/68・Codex `has_any_findings: false`）**、および **GitHub Issue #1 `0016_api_tokens` フォルダー・操作別 API トークン＋AccessKit `v0.1.0` 管理面統合＋Rust Gateway `apiTokenId` 再認可（PR #42 / `8d37727`: `FORCE RLS` 42 テーブル・Rust 146 テスト・単体 16/70・PG 15/75・Codex `has_any_findings: false`）** を完了・CI **4/4 全緑**で検証済み。
- **移行・カットオーバー残課題（Phase 5）**:
  - 本番同等 Staging 規模での大規模 PITR 復元訓練、および実外部サービス（リモート HTTPS R2/S3・Okta/Entra ID・LLM/Ollama）接続検証を残課題として管理する（必要に応じた CAS/Legal Hold Web UI・フォルダ一括完全削除 API 含む。これらと最終カットオーバー完了まで既存 Edge `apps/api` を共存維持）。
- **次の Gate**: **Phase 5 Cutover & Production Readiness Gate**（`apps/web` ↔ `apps/api-oltp` ↔ 実 S3/R2 ↔ Rust バイナリ統合）。
