# Files 再構築ロードマップ v2（Composable Architecture Standard v0.1 準拠）

本ロードマップは `1 Issue = 1 delta` の原則に基づき、Phase 0〜5 を検証可能な単位で進行する計画および完了実績記録である（最新基準: `main` @ `dbd5c92`, `2026-12-30`）。各 Issue は対象受入 ID（`AC-xx`）の負の試験・実環境試験を伴って完了とする。

---

## Phase 0: Design Gate（設計・規約・境界の固定） — 完了（PR #6 / `f6f7868`）

- [x] `AGENTS.md`（プロジェクト固有開発規約）の作成
- [x] `docs/Project_Profile.md`（プロファイル・正本・信頼境界・Fit & Gap）の作成
- [x] `docs/adr/0001-enterprise-oltp-control-plane.md`（Node.js LTS + PG + Kysely 方針）
- [x] `docs/adr/0002-rust-content-engine-boundary.md`（TS + Rust 2 言語 & Content Engine 分離）
- [x] `docs/adr/0003-composable-tools-adoption.md`（4 ツールの採用境界）
- [x] `docs/roadmap-v2.md`（本計画）の作成
- **Gate 通過条件**: `AC-01`, `AC-02`（Design Gate）および PO 承認。

---

## Phase 1: Rust `files-content-engine` の切り出し（最小の多言語縦断スライス） — 完了（PR #7〜#11）

現行 `apps/api` で最もボトルネックとリスクが高い純 TS バイナリ/スキャン処理（ZIP・OOXML/PDF 抽出・DLP）を独立した Rust サービスへ再実装し、単体品質と TS との比較実測を示した。

### [x] Issue 1.1: Cargo workspace・HTTP/UDS スケルトン・契約 Schema 整備（PR #7 / `12b7280`）
- `services/content-engine`（Cargo workspace）を新設し、バージョン管理された JSON/HTTP API 契約（`/health`, `/v1/zip`, `/v1/extract`, `/v1/dlp/scan`）とサイズ/タイムアウト上限を定義。
- `Cargo.lock` 固定、採用クレートのライセンス・CycloneDX 1.5 SBOM・`cargo clippy -- -D warnings` を CI（`.github/workflows/content-engine-ci.yml`）へ組み込み。
- **検証**: `AC-03`, `AC-39`, `AC-40`（契約スキーマ整合・起動・ヘルスチェック）。

### [x] Issue 1.2: ストリーミング ZIP ビルダー（DEFLATE 対応）と負の試験（PR #8 / `6246e5a`）
- 現行 [zip-builder.ts](../apps/api/src/services/zip-builder.ts)（STORE のみ・100MiB 上限）を置き換え可能な Rust ストリーミング DEFLATE/STORE ZIP 生成を実装。
- Zip-Slip（パストラバーサル）、ヌルバイト、重複パス、エントリ数/展開後サイズ上限、破損入力に対する厳格ガードを実装。
- **検証**: `AC-18`, `AC-41`（負の試験 + 現行 TS 実装との実行時間・ピークメモリ比較ベンチマーク）。

### [x] Issue 1.3: OOXML / PDF テキスト抽出 + 線形時間 DLP スキャナ（PR #9 / `27dfd92`）
- 現行 [ooxml-text-extractor.ts](../apps/api/src/services/ooxml-text-extractor.ts) と [dlp-scanner.ts](../apps/api/src/services/dlp-scanner.ts) に対応する処理を Rust で再実装（Zip Bomb / 展開率上限 / ネスト深さ制限 / UTF-8 検証 / 非暗号化 PDF 抽出対応）。
- Rust `regex` クレート（線形時間マッチング）により ReDoS を構造的に排除し、クレジットカード（Luhn）・マイナンバー（Mod-11）・メール大量検出・テナントカスタムパターンを評価。
- 検査プロファイル（`not-required | advisory | required`）を実装し、**生 PII 原文を応答やログに一切返さない**構造を強制。
- **検証**: `AC-16`, `AC-18`。

### [x] Issue 1.4: Control Plane アダプタ接続と障害隔離試験（PR #10 / `27b3a85`）
- `apps/api` 側に Content Engine 呼び出しアダプタ（タイムアウト・同時実行上限・フォールバック禁止ガード）を追加。
- `required` 経路では Content Engine 停止/タイムアウト時に 0 bytes で拒否（`advisory` 格下げ禁止）し、無関係操作が継続することを実証。
- **検証**: `AC-15`, `AC-16`, `AC-29`, `AC-42`。

### [x] Phase 1 独立レビュー追補（ハードニング）（PR #11 / `d3e1963`）
- ReDoS ガード強化、4 MiB 日本語 DLP 対応、`inputSha256` 応答照合、有界 ZIP 読込、CI `cargo audit`・CycloneDX SBOM 検査統合。

---

## Phase 2: Control Plane（Node.js LTS + PG + Kysely）＆ `TimelineKit` / `AccessKit` 統合 — 完了（PR #12〜#16）

`apps/api-oltp`（Node.js `>=22.15.0` + Hono + `@hono/node-server` + PostgreSQL + Kysely + `pg-boss`）を構築し、CI（`.github/workflows/oltp-ci.yml`）の実 PostgreSQL + FORCE RLS 環境で検証済み。

### [x] Issue 2.1: Enterprise OLTP 基盤（Node.js LTS + PostgreSQL + Kysely + Outbox）構築（PR #12 / `5757aea`）
- 実 PostgreSQL スキーマ・マイグレーション・非スーパーユーザー実行ロール・FORCE RLS・Kysely リポジトリ・Transactional Outbox / `pg-boss` 基盤を構築。
- Closure Table + 8-role capability 認可を PG 上で実装し、単体判定と一覧/検索/COUNT/LIMIT の同値性を実 DB で検証。
- **検証**: `AC-09`, `AC-20`, `AC-21`, `AC-22`, `AC-24`。

### [x] Issue 2.2: `TimelineKit` 統合と監査・タイムライン分離（`OBS-01` 是正）（PR #13 / `20a7cf8`）
- `@timelinekit/core 0.4.0`（vendor tarball）を統合し、利用者向け活動投影テーブル/API・opaque cursor・`accessVersion`・永続冪等性キーで `OBS-01` を是正。
- コメント編集・削除時の対象アイテム現在アクセス権再検証を追加し負の試験を整備。
- **検証**: `AC-04`, `AC-23`, `AC-26`, `AC-34`, `AC-35`（API/PG 側完了。`apps/web` への `<timeline-kit>` 実ブラウザ統合 E2E は Phase 5 Item 1c-1 / PR #29 で完了）。

### [x] Issue 2.3: `AccessKit` 部分統合（平坦管理認可 + `protector-json` + `enforcement`）（PR #14 / `907cd61`）
- `@accesskit/core` / `provider-casl` / `protector-json` / `enforcement` / `dlp`（`0.0.0` vendor tarball、PR #41 にて `v0.1.0` / `e323125` へ更新）を組み込み、既存フォルダ ACL と **AND 合成**。
- 平坦管理リソース認可・DTO 許可リスト投影・確定 bytes 配送・epoch 変化時再読込を適用。
- **検証**: `AC-03`, `AC-05`, `AC-11`, `AC-12`, `AC-13`, `AC-15`, `AC-40`。

### [x] Issue 2.4: `Retraced` + `OpenTelemetry` 監査・可観測性分離（PR #15 / `160ff8d`）
- Outbox からの `Retraced` 配送パブリッシャ（不変監査スコープ・重複排除・停止時保持・容量監視）と `OpenTelemetry` 計装（機密属性除去・相関 ID）を接続。
- **検証**: `AC-27`, `AC-28`, `AC-29`。

### [x] Phase 2 独立レビュー追補（ハードニング）（PR #16 / `5f4e3fb`）
- `AccessKit` stale epoch 検証、ゲスト隔離、削除済み祖先 ACL 遮断、health / role ガード強化。

---

## Phase 3: `Nobita` & `Draflow` 統合（プロダクト拡張） — 完了（PR #17〜#19）

### [x] Issue 3.1: `Nobita` による `Files Notes`（軽量ネイティブ文書）導入（PR #17 / `79fb263`）
- `@nobita/core 0.1.0`（vendor tarball）を `apps/api-oltp` へ統合（`0005_files_notes.ts`）。文書 JSON の版管理・競合検知・ソフト削除・添付アップロード認可をホスト PG で永続化。
- Office 文書（Collabora/WOPI）との棲み分け（バイナリ同期対象からの `.nobita.json` 除外含む）。
- **検証**: `AC-34`, `AC-35`, `AC-40`（API/PG 側完了。`apps/web` の `<nobita-editor>` 実ブラウザ IME/A11y 検証は Phase 5 Item 1c-2 / PR #30 で完了）。

### [x] Issue 3.2: `Draflow` によるガバナンス自動化・承認ワークフロー導入（PR #18 / `33583fe`）
- `@draflow/* 0.1.0`（vendor tarball）を `apps/api-oltp` へ統合（`0006_draflow_governance_workflows.ts`）。ルール評価・Human Task 承認・承認証跡（対象版・主体・operation ID）束縛によるホスト側原子的 commit、定義版固定、取消競合シリアライズを実装。
- **検証**: `AC-23`, `AC-36`。

### [x] Phase 3 独立レビュー追補（ハードニング）（PR #19 / `247d036`）
- Note CRUD の `Retraced` 監査/認可整合、Draflow トリガ/隔離境界強化、`ruleEvidence`・ペイロードサイズ上限強制。

---

## Phase 4: Rust Data Plane / デスクトップ同期クライアント — 完了（PR #20〜#22）

### [x] Issue 4.1: `files-sync` CLI / デスクトップ同期エージェント（Rust）（PR #21 / `bbde626`）
- `services/content-engine/crates/files-sync` と OLTP 同期 API（`0008_sync_engine.ts`）を構築。並列チャンク転送・SHA-256 差分同期・`watch` 監視・FORCE RLS・実バイナリ ↔ PG E2E 検証を完了。
- **検証**: 認証・失効パージ・競合解決・`required` 検査 fail-closed（帯域・ピークメモリの大規模実測は Phase 5 残課題）。

### [x] Issue 4.2: Rust Data Plane Gateway（PR #20 / `497a2ab`）
- `services/content-engine/crates/data-plane-gateway` と HMAC 配送チケット/直前再認可 API（`0007_data_plane_delivery.ts`）を構築。ダウンロード直前再認可・検査済み bytes 配信・PDF 動的透かし・失効/epoch 検証・実バイナリ ↔ PG E2E 検証を完了。
- **検証**: `AC-12`, `AC-16`, `AC-18`, `AC-19`。

### [x] Phase 4 独立レビュー追補（ハードニング）（PR #22 / `3f864f6`）
- **C-1 / C-2 / H-1 / H-4 / H-5 / H-6 / H-7 / H-8 / M-1 / M-2 / M-4** を解消（新規外部依存ゼロ）:
  - `confidential` ファイルの `download` 時動的透かし強制、`delivery-ticket` TTL クランプ、内部 Bearer 32 文字未満拒否、同期 `bootstrap`/`delta` での `fileId` 列挙防止・`authzEpoch` 必須化・`initSyncUpload` 認可前倒し・予約タグ `'quarantined'` 拒否・`enforceDlpRuleUpdate` の `authz_epoch` 更新。
  - Gateway パス経由ルート削除・URL/chunked 検証・PDF 透かし構造検証（`/XRefStm`/`/ObjStm`/hex 名/重複 `/Contents`/孤立 `/Page`/分割ストリーム `q`/`Q` + インライン画像・辞書デリミタ・リテラル状態保持）。
  - `files-sync` 404 ルートパージ・`AuthConfig::Bearer` `Debug` マスク・URL/chunked 検証・403 bootstrap 統合更新・`watch` 指数バックオフ・非 racy タイムスタンプ（`RACY_CLEAN_WINDOW_MS = 2_000`）バインディングによる安全な fast-skip。
  - DLP カスタム正規表現の構文検証を Rust `regex::RegexBuilder` へ一本化（`/v1/dlp/scan` HTTP `400` → `DLP_UNSUPPORTED_RULE`）。
- **検証実績（PR #22 / `3f864f6`）**: Rust 7 クレート **20 スイート / 132 テスト**、7 JSON Schema、CycloneDX 1.5 SBOM **98 コンポーネント**、`@files/api-oltp` 単体 **7 ファイル / 34 テスト**・PG 統合 **8 ファイル / 28 テスト**（CI `oltp-pg-foundation` / `rust-content-engine` / `control-plane-adapter` 3/3 SUCCESS）。

---

## Phase 5: カットオーバー・UI 統合・本番運用準備（進行中: PR #24〜#90 完了）

### 完了済み（PR #24〜#90）

- [x] **Item 2 — 実 S3 互換 / R2 SigV4 アダプタ ＆ Rust Content Engine `objectKey` 直接ストリーミング（PR #24 / `38eb65a`）**
  - 共有 Rust クレート `services/content-engine/crates/object-store`（`files-object-store`、pure-Rust SigV4 + `FsObjectStore`/`S3ObjectStore` + `validate_tenant_object_key`）を新設し、`files-content-engine`（`/v1/zip`, `/v1/extract` `objectKey` 直接ストリーミング）と `files-data-plane-gateway` の S3/FS バックエンドを統一。
  - Node `@files/api-oltp` にゼロ依存 SigV4 S3/R2 アダプタ（`apps/api-oltp/src/repositories/s3-object-store.ts`）を追加し、`inputSha256` 検証付き `objectKey` 検査委譲へ接続。CycloneDX 1.5 SBOM **98 → 99 コンポーネント**、CI `REQUIRE_S3_STREAMING_E2E=1` を有効化。
  - **検証**: Rust **8 クレート / 23 スイート / 144 テスト**、PG 18 + SigV4 S3 + 実 3 バイナリ E2E（`s3-object-streaming.pg.test.ts`）。実リモート HTTPS R2/S3 環境接続は運用検証残課題（Rust `S3ObjectStore` は TLS 非依存 `http://` 設計のためリモート HTTPS 時はローカル TLS プロキシ併用）。
- [x] **Item 3 — AI ガバナンス（`AI-01`〜`AI-03`）外部モデル送信禁止ガード（PR #25 / `c487be7`）**
  - `apps/api-oltp/src/domain/ai-egress-guard.ts`（モデルレジストリ検証・`local_closed -> external_cloud` フォールバック禁止・`confidential` 外部送信 fail-closed・`'public'` 自動適用禁止）、`0009_ai_governance.ts`（`ai_classification_suggestions` / `ai_usage_ledger`、`FORCE RLS`）、3 フェーズ HTTP ルート（`POST /v1/oltp/files/:fileId/ai-classify`, `POST /v1/oltp/ai/suggestions/:suggestionId/decide`, `PATCH /v1/oltp/files/:fileId/classification`）を実装。
  - **検証**: `AC-17`, `AC-30`, `AC-31`, `AC-32`（`ai-egress-guard.test.ts`、`ai-governance.pg.test.ts`）。実外部 LLM / ローカル Ollama 実接続は合成モック検証のみ。
- [x] **Item 1a — OIDC PKCE 認証・サーバーセッション・SCIM 2.0 プロビジョニング（PR #26 / `e005a80`）**
  - `0010_oidc_scim_sessions.ts`（`sessions`, `scim_tokens` を含む **`FORCE RLS` 計 36 テーブル**、`files_auth_lookup_owner` による 3 種 `SECURITY DEFINER` 前段ルックアップ）を追加。
  - PKCE S256・AES-256-GCM state cookie・RS256/ES256 検証・CSRF `Origin` 強制・ゲスト非昇格・SCIM 2.0 `/scim/v2/*`（即時セッション失効 + `permission_epoch`/`authz_epoch` 更新 + `sync_changes` `user.suspended`）を実装。
  - **検証**: `AC-14`, `AC-19`, `AC-20`, `AC-21`, `AC-27`（`oidc-scim.test.ts`、`oidc-scim.pg.test.ts`）。実 Okta/Entra ID 接続は RS256 ローカルモック IdP 検証（PR #37/#38 で隔離 Docker `ssojet/mock-idp` Okta/Entra 方言 5 スイート結合検証へ拡充済み。実クラウドテナント検証は残課題）。
- [x] **Item 1b — `apps/web` → `apps/api-oltp` 接続切替 ＆ Chromium Playwright E2E（PR #27 / `3eb25fc`）＋ P2 追補（PR #28 / `4e5e043`）**
  - `apps/api-oltp/src/web-bff-routes.ts`（`/api/*` Web BFF・dev-auth loopback ガード・Closure ACL / 8-role capability・削除済み祖先 404・`uploader` delta 隔離・`upload-complete` ロールバック補償・cursor-bound sort・`REPEATABLE READ`・`is:<classification>` 検索）、Next.js `/v1/oltp/:path*` rewrite、Web `sync-store`（`authzEpoch` / `cacheGeneration` / `pendingRebootstrap` / bootstrap 失効通知・WS `501` フォールバック）を実装。
  - PR #28 で PR #27 残存 P2×3 件（BFF フォルダ作成/移動の `lookupIdempotentOperation` → `lockTenantFolderHierarchy` ロック順序統一、`file.updated` の `version` → `metaVersion` フォールバック投影、共有 `createFolder()` からの `folder.created` 原子的 `sync_changes` 発行）を解消。
  - **検証（PR #28 時点）**: `@files/api-oltp` 単体 **11 ファイル / 47 テスト**、実 PG 18 統合 **12 ファイル / 45 テスト**、`@files/web` 単体 **353 テスト**、実ブラウザ Chromium Playwright E2E（`oltp-cutover.spec.ts`）**3/3 PASS**。
- [x] **Item 1c-1 — `<timeline-kit>` Web BFF・`OBS-01` ファイル活動投影・Chromium E2E（PR #29 / `a45d90a`）**
  - `apps/api-oltp` に `/api/items/:itemType/:itemId/timeline*`・`/api/comments/:commentId`・`/api/permissions`・`/api/principals/search` Web BFF を配線し、`permission.view` 認可・継承付与・`advanced_roles_enabled`・`grantableRoles` 整合を修正。
  - `apps/web` で Light-DOM ARIA tabpanel・日本語 IME 誤爆防止・`409 VIEW_CHANGED` 時の内部メモ即時破棄・`mid-import` 選択切替ガードを統合。
  - **検証**: `oltp-timelinekit.spec.ts`（3 テスト）を含む Chromium OLTP E2E 検証済み。
- [x] **Item 1c-2 — `<nobita-editor>` Web BFF・FS 添付ストア・`sync_changes`・Chromium E2E（PR #30 / `1afbd7b`）**
  - `apps/api-oltp` に `/api/notes*` 8 ルート・FS `NoteAttachmentStore`（`nosniff` / `default-src 'none'; sandbox` / `private, no-store`）・`actorDisplayName` 射影・保存/復元時 `sync_changes` `file.version_finalized`（`files.version` → `metaVersion`）を実装。
  - `apps/web` で CSP + Linear トークン下 `<nobita-editor>`・日本語 IME・明示保存・PNG 添付・`409` 保存競合解決・危険 URL 遮断・権限剥奪フェンスを統合。
  - **検証**: `AC-34`, `AC-35`, `AC-40`, `UI-01`, `UI-02`（`oltp-nobita-notes.spec.ts` 2 テスト含む Chromium OLTP E2E 検証済み）。
- [x] **Item 1c-3 — Draflow ガバナンス／承認 UI の Web BFF 配線・Chromium E2E（PR #31 / `1fa29de`）**
  - `apps/api-oltp` に Cookie 認証 + CSRF `Origin` + `Cache-Control: private, no-store` の `/api/governance/*` 9 ルート（`listGovernanceRules` / `listGovernanceWorkflows` 含む）、`files.name` / `users.display_name` 射影（生メールアドレス非露出）、`telemetry-sanitizer.ts` 7 ルートテンプレート登録を実装。
  - `apps/web` に `/admin/governance`（`await connection()` CSP nonce 整合・`member`/`guest` fail-closed `governance-access-denied`）、`AdminGovernanceApprovalsSection`（Light-DOM tablist/tabpanel、スクロール可能セマンティックテーブル、ネイティブ `<ModalShell>` 詳細・`ruleEvidence`）、`registerAuthPurgeHook` + 401/403 即時状態消去、承認/キャンセル中フィルタ切替レース防止（`statusFilterRef` / `activeTabRef`）を実装。
  - **検証（PR #31 / `1fa29de`）**: `AC-36`, `AC-37`, `AC-38`, `AC-41`, `SEC-01`, `ARC-01`, `OBS-01`（`@files/api-oltp` 単体 **11 ファイル / 48 テスト**、実 PG 18 統合 **12 ファイル / 48 テスト**（`web-bff.pg.test.ts` 14 テスト）、`@files/web` 単体 **356/356 PASS**、Chromium Playwright E2E `pnpm test:e2e:oltp` **11/11 PASS** — `oltp-cutover` 3 + `oltp-draflow-governance` 3 + `oltp-nobita-notes` 2 + `oltp-timelinekit` 3）。
- [x] **Phase 5 独立レビュー追補① — バックエンド & Rust セキュリティ・整合性ハードニング（PR #32 / `e651f59`）**
  - `C-1`, `C-2a`, `H-1`〜`H-12`, `M-1`〜`M-4` を解消（新規外部依存ゼロ・DB マイグレーション追加なし）。
  - `upload-put` の試行単位ステージングプレフィックス（`<tenantId>/<sessionId>/<attemptId>`）＋原子的スワップ＆試行単位クリーンアップ、`countEffectiveOwners(..., excludePermissionId?)` による最後の有効 `owner` 保護、`PATCH /api/files/:fileId` の `NoteValidationError` → `400 INVALID_NAME`、S3 Range GET HTTP 200 全文応答時の有界プレフィックス読込（`readPrefixBytes` + ストリームキャンセル）を実装。
  - OIDC `/auth/callback`・Cookie/CSRF/SCIM・AI ガード・Web BFF 認可/移動/epoch 整合・Rust `object-store`/`content-engine`/`data-plane-gateway`/`files-sync` 境界ハードニングを実施。
  - **検証（PR #32 / `e651f59`）**: Rust **8 クレート / 23 スイート / 144 テスト**（`cargo clippy -- -D warnings` 0 件警告）・7 JSON Schemas・CycloneDX 1.5 SBOM **99 コンポーネント**、`@files/api-oltp` 単体 **11 ファイル / 49 テスト**、実 PG 18 + FORCE RLS 統合 **12 ファイル / 50 テスト**（`web-bff.pg.test.ts` 15 件、`ai-governance.pg.test.ts` 4 件、実 3 Rust バイナリ + SigV4 S3 E2E 含む）。
- [x] **Phase 5 独立レビュー追補② — フロントエンド世代フェンシング・UI 競合ガード・CI OLTP E2E ゲート（PR #33 / `9c5f574`）**
  - `H-13`, `H-14`, `M-5` を解消（新規外部依存ゼロ・DB マイグレーション追加なし）。
  - `H-13`: `sync-idb.ts` `purgeGeneration` フェンス・`clearAllObjectStores` 先行消去・1500ms 有界 `onblocked` タイムアウト、`sync-store` `resetMemoryOnly` / `unauthenticated` 先行適用・`authStatus`/`cacheGeneration` 永続化ガード・identity 切替 `emit()`＆非同期後世代チェック・`resetRequired: true` 強制再ブートストラップ。
  - `M-5`: `nobita.ts` 安全デコード、`AdminGovernanceApprovalsSection`（`busyOperationIds` Set・`detailOpenRef`/`detailOperationIdRef`・`userScopeKey` リセット＆再読込・`scopeGenRef` ミューテーションフェンス）、`AdminGovernancePageClient`/`FileViewerPage` フォーカス/可視復帰再検証＆`noteAccessKey` リマウント、`NobitaNoteEditor`/`TimelineKitPanel`/`timeline-provider` 401/403/404 ドラフト破棄＆`registerAuthPurgeHook` / `runAuthPurgeHooks()`。
  - `H-14`: `next.config.ts` loopback 限定 `LOCAL_API_ORIGIN` 本番 rewrite、`proxy.ts` `E2E_ALLOW_HTTP_ORIGIN=1`（`'unsafe-eval'` なしの厳格 per-request nonce `script-src 'self' 'nonce-...' 'strict-dynamic'`）、`playwright.oltp.config.ts` `E2E_OLTP_USE_PROD_BUILD=1`、全 4 `e2e/oltp-*.spec.ts` で 0 `securitypolicyviolation` アサート＆SCIM サスペンド/ログアウト後 `sessionStorage`＋`files_sync_ws_v1:*` IDB 実消去検証、`.github/workflows/oltp-ci.yml` に **`oltp-web-e2e`** CI ジョブを新設。
  - **検証（PR #33 / `9c5f574`）**: CI **4 ジョブ全緑**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, **`oltp-web-e2e`**）、Rust **8 クレート / 23 スイート / 144 テスト**・SBOM **99**、`@files/api-oltp` 単体 **11 ファイル / 49 テスト**・PG 18 統合 **12 ファイル / 50 テスト**、`@files/web` 単体 **358/358 PASS**、既定プロダクションビルド + `.next-e2e-oltp` プロダクションビルド PASS、厳格 per-request nonce CSP 下 Chromium Playwright E2E `pnpm test:e2e:oltp` **11/11 PASS**（0 `securitypolicyviolation`、SCIM/ログアウト後 `sessionStorage` + IDB 実消去確認）。
- [x] **`AC-25` 大規模性能実測 & PostgreSQL 18 PITR 復元訓練スイート（PR #34 / `b5eff95`）**
  - `apps/api-oltp/scripts/bench-pg-1m.mjs`（`pnpm oltp:bench:1m`）、`bench-files-sync.mjs`（`pnpm oltp:bench:sync`）、`drill-pg-pitr.mjs`（`pnpm oltp:drill:pitr`）、共通ヘルパー `lib/bench-utils.mjs`（+ `.d.mts`）、単体テスト `ac25-bench-utils.test.ts`（3 件）、および Runbook [oltp-backup-pitr-and-benchmark.md](runbooks/oltp-backup-pitr-and-benchmark.md) を追加（新規依存ゼロ・スキーマ変更なし）。
  - **実測（Mac Studio / 隔離 `postgres:18-alpine` 18.7）**:
    - PG 18.7 1M シード（`24.29s`、正しさ & `FORCE RLS` 全 `PASS`）。
    - Rust `files-sync` (`--release`): 大容量 8×8 MiB Upload **`64.98 MiB/s`** (RSS `19.75 MiB`) / Download **`95.38 MiB/s`** (RSS `22.39 MiB`)、小容量 500×16 KiB Upload `27.17 files/s` (RSS `6.45 MiB`) / No-op **`70.82 ms`** (`7,060.15 files/s`, RSS `5.63 MiB`) / Download `53.60 files/s` (RSS `7.05 MiB`)、差分 25/500 Push `1.14s` / Pull `0.54s`、SHA-256 全件一致 `PASS`。
    - PG 18.7 PITR ドリル: 物理ベースバックアップ `4.24 MiB`、実 WAL セグメント `5`（`restore_point` WAL 完了＋`.done` マーカー確認）、**RTO `1.05s〜3.32s` / RPO `0`**、`FORCE RLS` 36 テーブル & 最小権限ロール維持 `PASS`。
- [x] **Migration `0011_scale_indexes` & Web BFF `includeTotalCount: false` ＋ 1M Before/After 実測（PR #35 / `d71d86d`）**
  - `0011_scale_indexes.ts`（`pg_trgm` + 7 非破壊インデックス: `idx_files_keyset_c`, `idx_folders_keyset_c`, `idx_folders_deleted`, `idx_files_classification_keyset_c`, `idx_files_name_trgm`, `idx_folders_name_trgm`, `idx_ai_suggestions_pending_queue`、`0001`〜`0011` 計 11 本・`FORCE RLS` 36 テーブル維持）と `authorization-repository.ts` `includeTotalCount?: boolean`（既定 `true`、Web BFF 未使用 8 箇所へ `false` 適用）を実装。
  - **1M Before/After 実測（`postgres:18-alpine` 18.7）**:
    - Case 1 Hotspot 50K P250: `COUNT+API` p95 `999.85 → 358.52 ms`（EXPLAIN `390.80 → 12.19 ms`, **32.1x**）、**Web BFF (`Case 1b`) p95 `17.57 ms`（p50 `13.90 ms`, 56.9x）**。
    - Case 4 `is:confidential`: `COUNT+API` p95 `1282.12 → 444.87 ms`（EXPLAIN `521.17 → 6.49 ms`, **80.3x**）、**Web BFF (`Case 4b`) p95 `14.15 ms`（p50 `12.26 ms`, 90.6x）**。
    - Case 6 AI Pending Queue: EXPLAIN `1.656 → 0.036 ms`（**46.0x**, hit `179 → 5`）、p95 `2.01 ms`。
    - 残課題: Case 5 低選択率 `ILIKE`（`roadmap-q4` + `is:confidential`）では PG プランナが `idx_files_name_trgm` でなく `idx_files_classification_keyset_c` を選択し BFF p95 `695.62 ms`（PR #36 `0012_trgm_search_definer` で解消済み）。
- [x] **Migration `0012_trgm_search_definer` & FORCE RLS 下 `pg_trgm` 候補 ID ルックアップ ＋ 1M Case 5 再実測（PR #36 / `595165f`）**
  - `0012_trgm_search_definer.ts`（`pg_trgm` + `btree_gin` 拡張、2 複合 GIN インデックス `idx_files_tenant_name_trgm` / `idx_folders_tenant_name_trgm`、最小権限 `files_search_index_owner` [`NOLOGIN NOSUPERUSER BYPASSRLS`・列レベル `SELECT` のみ] 所有のテナント固定 `SECURITY DEFINER` 候補 ID ルックアップ関数 2 種 `search_tenant_file_ids_trgm` / `search_tenant_folder_ids_trgm`: `app.tenant_id` 固定・`char_length >= 3`・`pg_catalog.chr(92)` エスケープ・上限 `1..10000` クランプ・`REVOKE ALL FROM PUBLIC`、`0001`〜`0012` 計 12 本・`FORCE RLS` 36 テーブル維持）を実装。
  - `authorization-repository.ts` に Unicode code-point 長判定 `selectPrimaryTrigramTerm` と `TRGM_CANDIDATE_CAP = 5_000`（`StaleCursorError` 検証後 0 件ショートサーキット・`<= 5,000` `id = ANY(...)` 絞込・`> 5,000` フォールバック、外側は `FORCE RLS` + Closure ACL を完全維持）を追加。詳細・ロールバックは Runbook [oltp-backup-pitr-and-benchmark.md](runbooks/oltp-backup-pitr-and-benchmark.md) §3.5。
  - **1M Before/After 実測（`postgres:18-alpine` 18.7 / シード `37.02s` / warmup 5・計測 30 / 正しさ & `FORCE RLS` 全 `PASS`）**:
    - Case 5a（`roadmap-q4` `ILIKE`, `COUNT+API`）: p95 `1205.09 → 37.69 ms`（p50 `31.76 ms`、EXPLAIN `441.65 → 16.63 ms` [`cand 0.645 ms / hit 168` + `outer 15.982 ms / hit 4,781` = `hit 4,949`]、**32.0x / EXPLAIN 26.6x**）。
    - Case 5c（`roadmap-q4` `ILIKE`, `BFF no-COUNT`）: p95 `695.62 (0011) → 22.38 ms`（p50 `18.04 ms`、**ベースライン比 53.8x / `0011` 比 31.1x**）。
    - Case 5d（広範囲 `doc` `>5K` フォールバック, BFF）: p95 `83.67 ms`（p50 `55.44 ms`）。
    - Case 5e（0 件 `nonexistent-q9` ショートサーキット, BFF）: p95 `2.11 ms`（p50 `1.87 ms`）。
    - 他ケース維持: Case 1b p95 `18.48 ms`（EXPLAIN `9.62 ms`）、Case 4b p95 `14.32 ms`（EXPLAIN `6.46 ms`）、Case 6 p95 `1.96 ms`（EXPLAIN `0.035 ms`, hit `5`）、Case 2 p95 `4.21 ms`。
- [x] **隔離 Docker `ssojet/mock-idp` OIDC / SCIM 2.0 実外部プロセス結合検証ハーネス（PR #37 / `1f2608e`）**
  - マルチアーキ digest 固定 `ghcr.io/ssojet/mock-idp@sha256:d92068e81b94fe465953dc198080ce9005a53518a3e1637bb953349deab76f14`（`v0.1.0`）＋隔離 `postgres:18-alpine`＋ループバック限定（`127.0.0.1`）実起動 `apps/api-oltp` による 5 スイート検証スクリプト `pnpm oltp:verify:idp`（`verify-mock-idp.mjs`, `mock-idp-utils.mjs` / `.d.mts`, `mock-idp-utils.test.ts` 4 件）および Runbook [oltp-mock-idp-verification.md](runbooks/oltp-mock-idp-verification.md) を追加（新規依存ゼロ・スキーマ変更なし・`finally` クリーンアップ順序保護済み）。
  - 実測知見として、① `users` の `name.givenName`/`familyName` 欠落（PR #38 で解消）、② `DELETE /scim/v2/Users/:id` 論理停止仕様（`OBS-02` 意図的維持）、③ 実 Entra ID 本番接続では Optional Claim `xms_edov` 付与または SCIM `objectId -> externalId` マッピングが必須であることを確認。
- [x] **Migration `0013_scim_user_name_fields` & SCIM `name.givenName`/`familyName` 永続化・返却（PR #38 / `0a69b59`）**
  - `0013_scim_user_name_fields.ts`（`users` に nullable `given_name` / `family_name` 列追加、`down()` は両列のみ削除、`0001`〜`0013` 計 13 本・`FORCE RLS` 36 テーブル維持）を実装。
  - `domain/scim.ts`・`repositories/scim-repository.ts` で `toScimUserResource` に `name: { formatted, givenName?, familyName? }` を返却し、`POST`/`PUT`/`PATCH`（`name.givenName`/`name.familyName`/`name`/pathless/`Remove`・連続オペレーション順序適用・同一オペレーション内 `displayName` 優先・部分 PATCH 時 `displayName` 非上書き）に対応。`mock-idp-utils.mjs` で `Update persisted` を必須 PASS 化。
  - **`pnpm oltp:verify:idp` 実測（Mac Studio / `3,424 ms` / 残存コンテナ `0` 件）**: Suite 1（Okta OIDC PKCE）、Suite 2（JWKS `rotate-keys` + 12/12 OIDC Fault）、Suite 3（Entra nOAuth `409`・未検証 JIT `403 EMAIL_NOT_VERIFIED`・事前バインド `oid` `302`/GUID `sys_admin`）、Suite 4（Okta/Entra SCIM Outbound `failed = 0`・無効化直後 `401`・`user.suspended`・`oid` 維持）全 **`PASS`**。Suite 5（SCIM Conformance）**Okta `23/24 PASS` / Entra `23/24 PASS`**（既知ギャップ `1` [`Deleted user is 404`]・予期せぬ失敗 **`0`**）。
  - **検証（PR #38 時点）**: CI **4 ジョブ全緑**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Rust **8 クレート / 23 スイート / 144 テスト**・7 JSON Schema・CycloneDX 1.5 SBOM **99**、`@files/api-oltp` 単体 **14 ファイル / 58 テスト**（`mock-idp-utils.test.ts` 追加）・PG 18 統合 **12 ファイル / 52 テスト**（`0001`〜`0013`、`FORCE RLS` 36 テーブル）、`@files/web` 単体 **358/358 PASS**、厳格 nonce CSP 下 Chromium E2E **11/11 PASS**。
- [x] **任意 Issue 2.5 — Tenant-Scoped CAS・Legal Hold / Retention 保護・2 フェーズ GC（Migration `0014_tenant_scoped_cas`, PR #39 / `97850a3`）**
  - `0014_tenant_scoped_cas.ts`（`storage_blobs`, `storage_blob_deletions` [`store_kind: 'sync' | 'note_attachment'`, `lease_token`/`lease_expires_at`], `legal_holds`, `retention_policies` の 4 テーブルを追加し **`0001`〜`0014` 計 14 本・`FORCE RLS` 36 → 40 テーブル**；`tenant_policies.cas_gc_grace_seconds`、`file_objects.blob_sha256` + `ON DELETE NO ACTION` 複合 FK `fk_file_objects_storage_blob`・部分インデックス 2 本、`SECURITY INVOKER` トリガ `sync_storage_blob_ref_count()`、`ai_usage_ledger` PG 15+ 列指定 `ON DELETE SET NULL (file_id)` による完全削除後の日次 AI 予算保持）を実装（新規 npm/Cargo 依存ゼロ）。
  - `domain/cas.ts`（`OLTP_CAS_GC_QUEUE = 'oltp.cas.gc'`, `policy: 'stately'`, キー `tenants/<tenantId>/blobs/<ab>/<cd>/<sha256>/<blobId>` `<= 1024` UTF-8 bytes）、`repositories/cas-repository.ts`、`repositories/legal-hold-repository.ts`、`outbox/cas-gc-worker.ts`、`server.ts`（`OLTP_CAS_GC_WORKER_ENABLED` + 起動時クリーンアップ）、`app.ts`（Legal Hold / Retention Policy / `DELETE /v1/oltp/files/:fileId/purge` / `GET /v1/oltp/storage/duplicates` / `GET /v1/oltp/storage/stats` / `POST /v1/oltp/storage/gc/run` 等 11 ルート）、`telemetry-sanitizer.ts`（8 テンプレート）、`retraced-publisher.ts` を追加・配線。
  - **セキュリティ・整合性**: `(tenant_id, sha256)` 厳格テナント分離（クロステナント重複排除禁止 / PoO 防御）、曖昧 commit 時 `isCasBlobCommittedInDb` ロールバック保護、重複一覧の `filePreviewAuthorizedSql` 取得前認可 & 隔離除外、Legal Hold（file/folder/user）および Retention Policy（classification/folder）による完全削除遮断（`423`）、フォルダ移動 / Draflow ファイル移動・隔離 / 分類変更・昇格（`manualClassifyFile`, `decideAiClassificationSuggestion`, `classifyFileWithAiGuard`, `moveFolderSubtree`, `PATCH /api/folders/:folderId`）の離脱ガード（フォルダ保持ポリシーは期限内コンテンツのみ対象）、フェンス付きリース・最大 10 回再試行（`dead_letter`）・シャットダウン abort 時継続ジョブ永続化 & 通常サイクル失敗伝播を備えた 2 フェーズ GC、直接ファイル権限削除時の `tenants.authz_epoch` 更新を実装。
  - **検証（PR #39 / `97850a3`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**、`@files/api-oltp` 単体 **15 ファイル / 63 テスト**（`cas.test.ts` +5）・PG 18 統合 **13 ファイル / 61 テスト**（`tenant-cas.pg.test.ts` +9、`0001`〜`0014`、`FORCE RLS` 40 テーブル）、Rust **8 クレート / 23 スイート / 144 テスト**・SBOM **99**、`@files/web` 単体 **358/358 PASS**、厳格 nonce CSP 下 Chromium E2E **11/11 PASS**。
- [x] **Migration `0015_tenant_storage_stats` — O(1) 区分別ストレージ集計カウンタ ＆ 整合 Reconcile API（PR #40 / `6467302`）**
  - `0015_tenant_storage_stats.ts`（`tenant_storage_stats (tenant_id, classification, active_file_count, active_bytes, trashed_file_count, trashed_bytes, updated_at)` を追加し **`0001`〜`0015` 計 15 本・`FORCE RLS` 40 → 41 テーブル**、新規 npm/Cargo 依存ゼロ）を実装。
  - **トリガ＆ロック規約（デッドロック回避）**: 遷移テーブルトリガ（`files` INSERT/UPDATE/DELETE は `pg_advisory_xact_lock_shared`、メタデータのみ UPDATE はノーロック；`folders.deleted_at` 切替および `reconcileTenantStorageStatsInTx` は `pg_advisory_xact_lock`、いずれも `ORDER BY tenant_id ASC`）。`propagate_folder_trash_before_delete()`（`ON DELETE CASCADE` 前に `COALESCE(OLD.deleted_at, MAX(anc.deleted_at))` を反映）、`moveFolderSubtree` の削除済み祖先拒否（多層防御）、マイグレーションバックフィルはトリガ先行設置→`DELETE`+バックフィル→`ENABLE/FORCE ROW LEVEL SECURITY` 順で実装。
  - **API・可観測性**: `GET /v1/oltp/storage/stats` を `files` フルスキャンから `tenant_storage_stats` O(1) 参照へ切替（後方互換維持の上 `byClassification` 追加）。管理者専用 `POST /v1/oltp/storage/stats/reconcile`（`BigInt` 厳密比較、`AuditCapacityExceededError` 再送出で 503 + `haltReason` 維持、`x-forwarded-for` 先頭 IP 正規化、`storage.stats_reconciled` Retraced `'u'` マッピング、`/v1/oltp/storage/stats/reconcile` OTel サニタイザ登録）を追加。
  - **1M PG 18.7 実測（`pnpm oltp:bench:1m` / シード `38.22s`）**: Case 7（Parallel `Seq Scan`）p50 `93.939 ms` / p95 **`110.851 ms`** / EXPLAIN **`120.312 ms`** (`hit=27,796`) → **Case 7b（O(1) `tenant_storage_stats` API）** p50 `1.434 ms` / p95 **`1.706 ms`** / EXPLAIN **`0.010 ms`** (`hit=1`) — **65.0x p95 / 12,031x EXPLAIN**。`storageStatsMatch: "EXACT"`、`trashed === 0`、`tenant-other` `confidential` 100 件 / `819,200` bytes、`app.tenant_id` 未設定 `0` 件。他ケース維持（Case 1b `17.841 ms` / Case 4b `13.912 ms` / Case 5a `39.197 ms` / Case 5c `22.820 ms` / Case 6 `1.749 ms`）。
  - **検証（PR #40 / `6467302`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **15 ファイル / 63 テスト**・PG 18 統合 **14 ファイル / 68 テスト**（`tenant-storage-stats.pg.test.ts` +7、`0001`〜`0015`、`FORCE RLS` 41 テーブル）、Rust **8 クレート / 23 スイート / 144 テスト**・SBOM **99**、`@files/web` 単体 **358/358 PASS**、厳格 nonce CSP 下 Chromium E2E **11/11 PASS**。
- [x] **AccessKit 5 パッケージ `v0.1.0` 更新（PR #41 / `f19bedb`）**
  - `vendor/accesskit/` の `@accesskit/{core,dlp,enforcement,protector-json,provider-casl}` を `0.0.0`（`e749425`）からリリース固定タグ **`v0.1.0`（`e323125ea96ce5357bcfbe2495f12d63d663023a`, Developer Preview, MIT）** へ置換し、`SHA256SUMS` / `README.md` / ルート `package.json`（`pnpm.overrides`） / `apps/api-oltp/package.json` / `pnpm-lock.yaml`（`+51 / -51`）を更新（新規外部依存ゼロ、`workspace:` 残存 0）。
  - `apps/api-oltp/tests/unit/accesskit-integration.test.ts` に 5 パッケージ `version === '0.1.0'` アサート、`listPresenterOf` 封印投影、および構造化自由文読取での必須 DLP 検出器欠落事前拒否（`0ffb6d1` 回帰）テストを追加。
  - **検証（最新 `main` @ `f19bedb`）**: `SHA256SUMS` **5/5 OK**、CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **15 ファイル / 64 テスト**（`accesskit-integration.test.ts` 6 件）・PG 18 統合 **14 ファイル / 68 テスト**（`0001`〜`0015`、`FORCE RLS` 41 テーブル）。
- [x] **GitHub Issue #1 — フォルダー・操作別 API トークン＋AccessKit `v0.1.0` 管理面統合＋Rust Gateway `apiTokenId` 再認可（Migration `0016_api_tokens`, PR #42 / `8d37727`）**
  - `0016_api_tokens.ts`（`api_tokens` テーブル追加、`0001`〜`0016` 計 16 本・**`FORCE RLS` 41 → 42 テーブル**、PG 15+ 列指定 `ON DELETE SET NULL (revoked_by)` / `(rotated_from_id)` 複合 FK、1 次元/NULL 禁止/許可リスト `CHECK`、部分一意 `uq_api_tokens_tenant_rotated_from`、`sync_upload_sessions.api_token_id`＋`ON DELETE SET NULL (api_token_id)` 複合 FK、`files_auth_lookup_owner` 所有 `lookup_api_token_by_hash(TEXT)` `SECURITY DEFINER`）を実装（新規 npm/Cargo 依存ゼロ）。
  - `domain/api-tokens.ts`（7 正規スコープ・デフォルト拒否ルートマトリクス）、`repositories/api-token-repository.ts`（`loadLivePrincipalInTx`・`FOR SHARE` 失効/回転直列化・所有者限定 `rotate`・期限切れ回転 `409`）、`security/accesskit-policy.ts`（`api_token`・`hardProhibitedFields: ['tokenHash']`・`guest` 拒否・`eqPrincipalId`・`validateWrite`）、`authorization-repository.ts`（5 重 AND・`includeSubfolders: true` 対象/中間削除除外・`listAuthorizedFolders`/`listAndSearchAuthorizedFiles` ガード・`pg_trgm` `COUNT`/`SELECT` 整合）、`delivery-repository.ts` & Rust `files-data-plane-gateway`（`ticket.rs`/`reauthz.rs`/`pipeline.rs` の `api_token_id` 検証＆再認可転送・管理者所有トークンの隔離 preview 遮断）、`sync-repository.ts`・`web-bff-routes.ts`・`app.ts`（`api_token_id` セッション束縛・非 `fls_` Bearer `401`・直接配信 `FOR SHARE` 再検証）、および契約 Runbook [oltp-api-tokens-contract.md](runbooks/oltp-api-tokens-contract.md) を追加。
  - **検証（PR #42 / `8d37727`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**（リトライ 2 回で全 4 指摘解消）、Rust **8 クレート / 23 スイート / 146 テスト**（`cargo clippy --all-targets -- -D warnings` 0 件）、`@files/api-oltp` 単体 **16 ファイル / 70 テスト**・PG 18 統合 **15 ファイル / 75 テスト**（`api-tokens.pg.test.ts` 7 シナリオ・ライブ Rust Gateway `apiTokenId` E2E 含む、`FORCE RLS` 42 テーブル）。
- [x] **GitHub Issue #2 — 冪等 `upload_operations`・サーバー側 SHA-256 検証・不変 `versionId` 履歴配送＋Rust Gateway `pinned_version_id` 束縛検証（Migration `0017_upload_operations`, PR #43 / `1743099`）**
  - `0017_upload_operations.ts`（`0001`〜`0017` 計 17 本・**`FORCE RLS` 42 → 43 テーブル**、`file_objects.version_id` 単一 DDL `NOT NULL DEFAULT gen_random_uuid()::text` & `UNIQUE (tenant_id, file_id, version_id)`、`file_objects.mime_type`、`DO $$` 非 `BYPASSRLS` 安全バックフィル、`sync_upload_sessions` 列拡張 [`expected_sha256_required`, `requested_classification`, `operation_id`]、`upload_operations` テーブル [15 分セッション TTL / 7 日保持・`CHECK (retention_until >= expires_at)`・`ON DELETE SET NULL (session_id)`]、新規 npm/Cargo 依存ゼロ）を実装。
  - `upload-init` / `upload-put` / `upload-complete` 冪等再実行、`GET /api/upload-operations/:operationId` & `GET /v1/oltp/upload-operations/:operationId`、AccessKit `v0.1.0` owner 限定 `upload_operation`（`ownerId eqPrincipalId`・`hardProhibitedFields: ['signedUrl', 'objectKey']`）、定数時間 SHA-256 検証（`422 FILE_HASH_MISMATCH`）、API トークンローテーション耐性（`api_token_id`＋`authz_epoch` 再束縛）、`FOR SHARE` ライブ再検証、非例外 conflict 監査/Outbox（`sink: 'retraced'`）、本番保持期限クリーンアップ（`cleanupExpiredUploadOperations`）、不変 `versionId` 履歴配信（`GET /api/files/:fileId/versions/:versionId/content-url|content`・`delivery-ticket` 任意 `versionId`・版別 `mime_type` 保持・Rust Gateway `pinned_version_id` 転送＆`REAUTHZ_BINDING_MISMATCH` 検証）、および契約 Runbook [oltp-upload-operations-contract.md](runbooks/oltp-upload-operations-contract.md) を追加。
  - **検証（PR #43 / `1743099`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**（リトライ 4 回で全 10 指摘解消）、Rust **8 クレート / 23 スイート / 147 テスト**（`cargo clippy --all-targets -- -D warnings` 0 件）、`@files/api-oltp` 単体 **17 ファイル / 76 テスト**・PG 18 統合 **16 ファイル / 83 テスト**（`upload-operations.pg.test.ts` 8 シナリオ・ライブ Rust Gateway 履歴 `versionId` E2E 含む、`FORCE RLS` 43 テーブル）。
- [x] **GitHub Issue #3 — 自動保存先ごとの機密区分必須化・AI 分類送信先制御・非同期分類ワーカー（Migration `0018_folder_ai_policies`, PR #56 / `52e77a6`）**
  - `0018_folder_ai_policies.ts`（`0001`〜`0018` 計 18 本・**`FORCE RLS` 43 → 45 テーブル**、`folder_ai_policies` [PK `(tenant_id, folder_id)`, `policy_version`, `classification_requirement`, `unset_fallback_action`, `ai_mode`, `allowed_route_ids` 制約, `ON DELETE SET NULL (updated_by)`]、`ai_classification_jobs` [`UNIQUE (tenant_id, file_id, file_version)`, `UNIQUE (tenant_id, operation_id)`, `lease_token`/`lease_expires_at`, `idx_ai_classification_jobs_lease`]、`pg-boss` キュー `oltp.ai.classify` 登録、新規 npm/Cargo 依存ゼロ）を実装。
  - `domain/folder-ai-policy.ts`（厳格単調合成 `composeEffectiveFolderAiPolicy`・転送前評価 `evaluateUploadClassificationPolicy`）、`domain/ai-egress-guard.ts`（`planForScope` および primary/fallback 各試行の `allowedRouteIds` 再検証）、`security/accesskit-policy.ts`（`folder_ai_policy`・`sys_admin`/`sec_admin` 限定・`hardProhibitedFields: ['providerApiKey', 'signedUrl', 'objectKey']`）、`AiClassificationWorker`（90 秒 lease・`max_attempts`・削除済み祖先 terminal `stale_discarded`・graceful shutdown 再投入・exponential backoff）、Sync（`init`/`commit`、ルート直下既存分類継承対応）・Web BFF（`upload-init`/`upload-complete` + 管理 BFF 6 ルート）・OLTP API 6 ルート・Retraced/OTel 監査計装・非管理者 `latestJob` 最小サマリー投影（`FileClassificationJobSummaryDto`）、および契約 Runbook [oltp-folder-ai-policies-contract.md](runbooks/oltp-folder-ai-policies-contract.md) を追加。
  - **非対象**: AC #5 のフロントエンド管理画面 UI（`apps/web`）は本 PR のスコープ外（API・AccessKit RBAC は実装済み）。
  - **検証（PR #56 / `52e77a6`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、Codex レビュー **`has_any_findings: false`**（リトライ 1 回で P2 × 3 指摘解消）、独立観点レビュー 3 視点全 23 件反映、`@files/api-oltp` 単体 **18 ファイル / 85 テスト**・PG 18 統合 **17 ファイル / 90 テスト**（`folder-ai-policies.pg.test.ts` 7 シナリオ含む、`FORCE RLS` 45 テーブル）。
- [x] **GitHub Issue #4 — 版別保持スナップショット・検証済み版/ゴミ箱復元・統一完全削除制御（Migration `0019_version_retention_restore`, PR #57 / `ba4ac8e`）**
  - `0019_version_retention_restore.ts`（`0001`〜`0019` 計 19 本・**`FORCE RLS` 45 → 47 テーブル**、`retention_policies.policy_version`、`file_objects.restored_from_version_id`、`file_version_retentions` [短縮・不変列改変禁止トリガ `trg_prevent_version_retention_shortening` / 直接削除禁止トリガ `trg_prevent_direct_version_retention_delete`]、`purge_jobs` [`UNIQUE (tenant_id, operation_id)`]、新規 npm/Cargo 依存ゼロ）を実装。
  - `domain/version-retention.ts`、`repositories/version-retention-repository.ts`（新規確定/置換アップロード/復元 CoW での保持期限引き継ぎスナップショット、動的ポリシー可視化、0 バイト/非 0 バイト境界と定数時間 SHA-256 検証＋TOCTOU 防止の検証済み版復元、ゴミ箱復元 `expandsSharingScope` サブツリー警告、`dryRun` 非永続化・`payloadHash` 冪等・`requireTenantAdmin` 降格時 `FORBIDDEN` 伝播・予期しないエラー伝播を備えた統一完全削除/定期パージ）、`outbox/retention-purge-worker.ts`（`OLTP_RETENTION_PURGE_QUEUE`）、AccessKit `v0.1.0` `version_retention_record`（`deny_guest_confidential_version_retention`、`hardProhibitedFields: ['objectKey', 'signedUrl', 'storageBucket']`）、OLTP API/Web BFF ルート（厳密前提条件検証 `400 INVALID_REQUEST` / `409 VERSION_CONFLICT`）、および契約 Runbook [oltp-version-retention-and-restore-contract.md](runbooks/oltp-version-retention-and-restore-contract.md) を追加。
  - **非対象**: `apps/api` / `apps/web` の変更および新規 npm/Cargo 依存追加はゼロ。
  - **検証（PR #57 / `ba4ac8e`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）事前レビュー通過＆GitHub Codex レビュー承認（`Codex Review: Didn't find any major issues. Swish!`）、`@files/api-oltp` 単体 **19 ファイル / 91 テスト**・PG 18 統合 **18 ファイル / 102 テスト**（`version-retention-restore.pg.test.ts` 12 シナリオ含む、`FORCE RLS` 47 テーブル）。
- [x] **GitHub Issue #5 — 読取専用メタデータ MCP アダプタ（PR #58 / `75b529d`）**
  - 新規マイグレーション **0 本**（`0001`〜`0019` 計 19 本・**`FORCE RLS` 47 テーブル維持**）、新規 npm/Cargo 依存 **0 件**、`apps/api` / `apps/web` 変更なし。
  - 既定無効・HTTP 経由限定・ランタイム DB/オブジェクトストア import ゼロの読取専用メタデータ MCP（`stdio`）アダプタ（`apps/api-oltp/src/mcp/{config,http-client,protocol,server,stdio-server}.ts`、4 ツール: `files_list_folders`, `files_search_metadata`, `files_get_file_metadata`, `files_get_version_metadata`）、および契約 Runbook [oltp-readonly-mcp-contract.md](runbooks/oltp-readonly-mcp-contract.md) を追加。
  - ホスト側 `GET /v1/oltp/auth/me`（`accessEpoch`・既定拒否 `OLTP_MCP_SYNTHETIC_TENANT_IDS` による `mcpSyntheticEligible`）、`POST /v1/oltp/mcp/audit-and-verify`（正規 ID / 厳密キー検証・ツール別スコープ事前検証・統一エラー `(404, RESOURCE_NOT_FOUND)` / `(409, STALE_CONTEXT)`・`SAVEPOINT mcp_allowed_audit` によるコミット直前失効再検証 `TOKEN_EXPIRED_BEFORE_COMMIT`）、`recordApiTokenAccessDeniedStrict`（監査永続化失敗時 `503 AUDIT_PERSISTENCE_UNAVAILABLE`）、AccessKit `v0.1.0` `revision: 2`（MCP メタデータ保護プロファイル・秘匿フィールド除去）、`OLTP_CURSOR_SIGNING_SECRET` 本番 32 文字以上起動ゲート、グローバル厳密全順序ロック規約統一（`upload_operations → sync_upload_sessions → oltp_folder_hierarchy → users → tenants → api_tokens → folders → files → file_objects`）、および `Retraced`/`OTel` マッピング（`metadata_read`/`metadata_denied` `'r'`・`/v1/oltp/mcp/audit-and-verify`）を実装。
  - **検証（PR #58 / `75b529d`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation` [初回既存 Flaky のため再実行 1 回で通過], `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）6 ラウンド（**`LGTM with P3 notes`: 0 P0 / 0 P1 / 0 P2**）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **20 ファイル / 99 テスト**（`readonly-mcp.test.ts` +8）・PG 18 統合 **19 ファイル / 103 テスト**（`readonly-mcp.pg.test.ts` +1 総合ライブ HTTP + stdio E2E、`FORCE RLS` 47 テーブル維持）。
- [x] **`AC-24` Outbox Flaky 解消 ＆ `PgBoss`/`OutboxWorker` 有界テアダウン回帰テスト（PR #59 / `29ab8aa`）**
  - テスト／ヘルパー 3 ファイルのみ変更（`apps/api-oltp/tests/pg/oltp-foundation.pg.test.ts`・`tests/helpers/outbox-test-cleanup.ts`・`tests/unit/outbox-test-cleanup.test.ts`）。本番コード・新規依存・新規マイグレーション **0**（`FORCE RLS` 47 テーブル維持）。
  - `AC-24` における DB `outbox_events.status === 'delivered'` コミット待機修正（`AbortSignal` 対応 `sleep`・`SET LOCAL statement_timeout = '3000'`）、`createCancellablePgBossDb` / `createCancellableOltpTestDb` による接続・ハンドシェイク開始前ストリーム追跡と `close` イベント待機・予期せぬ `pool.on('error')` 収集、`registerBossCleanup` による `start()`/`stop()` `try/finally` + `onTestFinished` 重複/逐次境界回収・厳格キャンセルサフィックス判定 `CANCELLATION_SUFFIX_RE`・`toError()` メタデータ/`stack` 保持、`flaky_five` イベント別＋drain 後アサーション、および回帰単体テスト 11 件を実装。
  - **検証（PR #59 / `29ab8aa`）**: CI **4/4 一発 `SUCCESS`**（リトライ 0 回：`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）7 ラウンド（**`LGTM`: 0 P0 / 0 P1 / 0 P2、P3×2**）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **21 ファイル / 110 テスト**（`outbox-test-cleanup.test.ts` +11）・PG 18 統合 **19 ファイル / 103 テスト**（`FORCE RLS` 47 テーブル維持）。
- [x] **Issue #54 — `C-02a` 入口台帳分離・同期（PR #73 / `6d4d562`）**
  - `docs/Project_Profile.md` の入口一覧で API トークン許可対象（`/api/*` 16・`/v1/oltp/*` 14・MCP 1）と Web セッション専用経路（67 ルート）を分離し、`AGENTS.md`（入口追加・変更時の台帳同期規約）および `docs/runbooks/oltp-api-tokens-contract.md` を同期（本番コード・新規依存・新規マイグレーション **0**）。
- [x] **Issue #70 — `C-01a` 正本・DB 全 47 テーブル 3 分類台帳（PR #74 / `7667517`）**
  - `docs/Project_Profile.md` に `apps/api-oltp` 全 47 テーブルの 3 分類（業務データ正本 26 / 派生 2 / それ以外 19）と正本所有・受け取り元を明記し、`AGENTS.md` にテーブル追加・変更時の台帳同期規約を追加（本番コード・新規依存・新規マイグレーション **0**）。
- [x] **Issue #51 PR 1/3 — `C-12d` ミューテーション検証基盤・upload/share 監査・`worker_cli_guard` カバレッジ（PR #76 / `2ddf4a8`、`Part of #51`）**
  - AST 自動発見型ミューテーション検証ランナー（`oltp:verify:mutations`、`apps/api-oltp/scripts/lib/security-mutation-targets.{mjs,d.mts}`・`verify-security-mutations.{mjs,d.mts}`）を追加し、現行 `apps/api-oltp/src/` から **684 件・診断 0 件**（`audit`: 130 / `authz`: 388 / `worker_cli_guard`: 166）を収集。
  - upload commit（`sync.upload.committed` + outbox）・share grant/update/revoke（`permission.granted|updated|revoked` + outbox）の PG 監査回帰テスト、および `worker-guards.test.ts` / `server-startup-guards.test.ts` / `migrate-guards.test.ts` 等の単体回帰テストを追加し、`AGENTS.md`（`C-12d` 実行時期）と `docs/Project_Profile.md`（`C-02a` 台帳）を同期。
  - 本番コード（`apps/api-oltp/src/`）変更 **0 件**・新規依存 **0 件**・新規マイグレーション **0 本**（`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #76 / `2ddf4a8`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）10 ラウンド（**`LGTM`: 0 P0 / 0 P1 / 0 P2 / 0 P3**、Option A スコープ内）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **25 ファイル / 176 テスト**・PG 18 統合 **19 ファイル / 104 テスト**、隔離ミューテーション **`worker_cli_guard` 166/166 KILLED**・upload/share 監査 **3/3 KILLED**（0 survived / 0 timeout / 0 errors）。
- [x] **Issue #51 PR 2/3 — `C-12d` `audit` ミューテーション全件解消（129/129 KILLED）＆ Retraced 未検証メール分類修正（PR #77 / `32cc221`、`Part of #51`）**
  - PG 統合 16 スイート・単体 2 スイートへ操作所有スコープ（`target_id` / `operation_id` / `sessionId` / `metadata_json` / `status`）の `audit_logs` アサーションを追加し、`verify-security-mutations.mjs` の Stage 1 マッピングを更新（`sync-repository.ts` へ `folder-ai-policies.pg.test.ts` を追加、`scim-repository.ts` を `auth-session-repository.ts` から分離）。
  - 本番コード修正 2 件（`+1 / -62`）: `apps/api-oltp/src/observability/retraced-publisher.ts`（`+1`: `resolveRetracedCrud` へ `case 'email_unverified_blocked':` を追加＋回帰単体テスト）、`apps/api-oltp/src/app.ts`（`-62`: `PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex` 内の到達不能な `UploadClassificationRejectedError` ハンドラを削除）。新規依存 **0 件**・新規マイグレーション **0 本**（`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #77 / `32cc221`）**: CI **4/4 `SUCCESS`**（リトライ 1 回: `ebc4ad9` にて 683 対象 AST 構文チェック単体テストの個別タイムアウトを `120_000` へ拡張）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）2 ラウンド（**`LGTM`: 0 P0 / 0 P1 / 0 P2 / P3×3 残余メモ**）、GitHub Codex レビュー **`has_any_findings: false`**（`c0551e4` / `ebc4ad9`）、`@files/api-oltp` 単体 **25 ファイル / 177 テスト**・PG 18 統合 **19 ファイル / 105 テスト**、隔離ミューテーション **AST 683 件・診断 0**・**`audit` 129/129 KILLED（全 129 件 `stage1_pg`）**・`retraced` ガード **13/13 KILLED**（0 survived / 0 timeout / 0 errors）。
- [x] **Issue #51 PR 3/3 — `C-12d` `authz` ミューテーション全件解消（379/379 KILLED）＆ 前提不変条件固定の監査済み除外 9 件（PR #78 / `1962318`、`Closes #51`）**
  - PG 統合 15 スイート・単体 3 スイートへ境界・役割・テナント・トークン・版・削除済み祖先・公開/秘匿投影の負の認可回帰テストを大幅補強し、`security-mutation-targets.mjs` に 2 件の単一不変条件二重防御グループ（`sync-bootstrap-root-folder-list-guards` / `sync-delta-root-folder-list-guards`）と、9 件の前提不変条件 AST ピン留め付き監査済み除外（`--dry-run` 表示・`--id` 照会・`--json` 出力対応）を整備。
  - 本番コード（`apps/api-oltp/src/`）変更 **0 件**・新規依存 **0 件**・新規マイグレーション **0 本**（`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #78 / `1962318`）**: CI **4/4 一発 `SUCCESS`**（リトライ 0 回：`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）10 ラウンド（**`LGTM`: 0 P0 / 0 P1 / 0 P2 / P3×1**）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **25 ファイル / 181 テスト**・PG 18 統合 **19 ファイル / 123 テスト**、隔離ミューテーション **AST 683 件・診断 0**・**`authz` 379/379 KILLED（単一 377＋二重防御結合 2）＋監査済み除外 9 件**（全 3 カテゴリ合計 **`674/674` KILLED＋除外 9 件・サバイバー 0**、Issue #51 クローズ）。
- [x] **Issue #48 — `C-09d` 本番 fail-closed 起動ガード・推移的 PG ロール検査・統一秘密ポリシー・試験 IdP 限定化（PR #79 / `fbfec6e`、`Closes #48`）**
  - 新規モジュール `apps/api-oltp/src/security/startup-guards.ts` を追加し、`NODE_ENV` 未設定／空文字／未知値の本番扱い（fail-closed）・`OLTP_ALLOW_NON_LOOPBACK=true` 時の本番厳格化・開発用設定単一台帳（`DEV_ONLY_SETTINGS_CATALOG`＋AST 漏れ検知 CI テスト）・全秘密の強度/見本/低エントロピー検証（`replace-`/`replace_`/`replace_with` 等拒否・マルチバイト長整合・秘密値非露出）・`hasExternalAiProviderConfig` / `hasValidCursorSigningSecretLength` の共通化を実装。
  - `server.ts` の `assertNonPrivilegedDbRole` を `current_user` / `session_user` の直接権限・`pg_has_role(..., 'MEMBER')` による推移的ロール所属・非システム表所有権/所属の検査へ強化し、`oidc.ts`・`app.ts`・`mcp/config.ts` で試験用 IdP（`allowLoopbackHttp` / loopback URL）と `allowTestHeaderAuth` を `NODE_ENV=test` 限定化。`docs/Project_Profile.md`（`C-02a`）および `docs/runbooks/oltp-readonly-mcp-contract.md` を同期（新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #79 / `fbfec6e`）**: CI **4/4 一発 `SUCCESS`**（リトライ 0 回：`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）4 ラウンド（**`LGTM`: 0 P0 / 0 P1 / 0 P2 / 0 P3**）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **26 ファイル / 280 テスト**（`startup-guards.test.ts` +83）・PG 18 統合 **20 ファイル / 130 テスト**（`startup-db-role-guards.pg.test.ts` +7：2 ホップ推移所属拒否・`NODE_ENV=development` 開発ログイン E2E 含む）、隔離ミューテーション **`worker_cli_guard` 172/172 KILLED**（0 survived / 0 timeout / 0 errors / 0 diagnostics）。
- [x] **Issue #69 先行ガード — `C-02b` 入口層 DB/保存先直接更新 AST ガード ＆ 単調減少ベースライン（PR #80 / `9487b66`、`Part of #69`・Wave 0 完了）**
  - ローカル読取専用 AST 静的検査スクリプト（`pnpm oltp:verify:entry-writes`: `apps/api-oltp/scripts/lib/entry-layer-write-guard.{mjs,d.mts}`, `apps/api-oltp/scripts/verify-entry-layer-writes.mjs`）と単体回帰テスト（`entry-layer-write-guard.test.ts`、9 テスト）を追加し、`.github/workflows/oltp-ci.yml`（`oltp-pg-foundation`、`fetch-depth: 0` + `--summary --check-base`）へ組み込み。`docs/Project_Profile.md`（`C-02a`）を同期。
  - 既存レガシー直接更新 **68 件**（`app.ts`: 18 / `web-bff-routes.ts`: 50、ドメイン別: `uploads: 45`, `folders: 8`, `permissions: 7`, `files: 5`, `note_attachments: 3`、`server.ts`/`mcp/*`/`outbox/*-worker.ts`: 0）を AST 葉トークン SHA-256 署名ベースの単調減少ベースライン（`68 → 0`）へ固定し、新規直接更新・置換・増加を CI で fail-closed 拒否（`apps/api-oltp/src/` 変更 **0 件**・新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #80 / `9487b66`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）10 ラウンド、GitHub Codex レビュー 4 リトライ（有効 P2×9 解消、R5 難読化エッジケース P2×2 見送り・根拠付き返信済み）、`@files/api-oltp` 単体 **27 ファイル / 289 テスト**・PG 18 統合 **20 ファイル / 130 テスト**、`oltp:verify:entry-writes --summary --check-base` 68/68 PASS。
- [x] **Issue #49 — `C-05d` 未定義フィールド・クエリ厳格拒否 ＆ 不正/混在フィールド書込の永続拒否監査（PR #81 / `298486e`、`Closes #49`・Wave 1 Step 1 完了）**
  - 一元リクエスト契約台帳 `apps/api-oltp/src/security/request-contracts.ts`（`REQUEST_CONTRACTS`: `/api/*`・`/v1/oltp/*`・`POST /v1/oltp/internal/delivery/reauthorize` 全 **171 非免除契約**）と、ESM 循環依存 TDZ を断つゼロ import リーフモジュール `request-contract-keys.ts` を追加。未知 query パラメータは全 171 契約で拒否し、JSON body 契約（`GET`/`HEAD`/`binary`/`multipart` 除く）では `Content-Length` 先行判定・非同期 `reader.cancel()` による tee-stream デッドロック回避・判別共用体 `BoundedBodyReadResult` での中央 `413`（`NOTE_TOO_LARGE` 維持 / 他 `PAYLOAD_TOO_LARGE`）・`400 INVALID_REQUEST` 拒否と未知フィールド拒否（送信値非返却）を実施。認証部品エンドポイント（`/auth/*`・`/scim/v2/*`）は免除、`/api/auth/me`・`/v1/oltp/auth/me`・`/api/auth/tos` は厳格検証対象。
  - `outbox-service.ts` に `FieldWriteDeniedError` / `recordFieldWriteDeniedAudit()`（独立 `withTenantTransaction`、フィールド名のみサニタイズ保存）を追加し、`PATCH /api/folders/:folderId`（`C-12d` authz AST 4 ターゲット維持）・`PATCH /api/files/:fileId`・`upsertFolderAiPolicy`・`governance-repository.ts`（`AUDITED_GOVERNANCE_AUTHZ_REFUSAL_REASONS` 許可リストで `INVALID_VALUE`/`INVALID_INPUT` の誤分類防止）へ接続。`GET /api/search` に `ownerId`/`tag` フィルタを追加し、未指定時はカーソル `normalizedScopeKey` から除外して後方互換性を維持。`docs/Project_Profile.md`（`C-02a`）を同期（新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #81 / `298486e`）**: CI **4/4 一発 `SUCCESS`**（リトライ 0 回：`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）4 ラウンド（R4 **`LGTM`: 0 P0 / 0 P1 / 0 P2**、非ブロッキング P3 文言メモ 1 件は本同期にて反映）、GitHub Codex レビュー **`has_any_findings: false`**（初回パス・リトライ 0 回）、`ESM_IMPORT_OK`、`@files/api-oltp` 単体 **28 ファイル / 295 テスト**（`security-mutation-targets.test.ts` 24/24 含む）・PG 18 統合 **21 ファイル / 131 テスト**（`request-contracts.pg.test.ts`・`draflow-governance.pg.test.ts` 含む）・`oltp:verify:entry-writes --summary --check-base` **68/68**（`regressions=0`）・`@files/web` **358/358**。
- [x] **Issue #45 — `C-06c` 認可拒否・隠蔽 404・認証済み CSRF・OIDC/開発ログイン失敗の永続監査 ＆ 非特定資格情報構造化運用ログ（PR #83 / `83ef148`、`Closes #45`・Wave 1 Step 2 完了）**
  - 一元拒否監査・隠蔽 404 分類モジュール `apps/api-oltp/src/security/denial-audit.ts`（`ROUTE_DENIAL_OPERATIONS`: `REQUEST_CONTRACTS` 全 171 契約と 1:1 対応、`validateTargetId` 既定厳格検証＋ハンドラ検証済みトリム許可リスト、重複クエリ Hono 互換 first-occurrence 処理、厳格セグメント配列 nested path 照合、非特定資格情報／未認証 CSRF／テナント未特定ログイン失敗向けサニタイズ済み構造化運用ログ）と `apps/api-oltp/src/repositories/denial-audit-repository.ts`（3 状態 `TargetAuthzInspection`、`folder_move` / `timeline_comment` / `trash_restore` / `file_version_prune`［`hasTrashedFolderPurgeGrantInTx` 再利用］/ `upload_init` / `note` の実認可同値隠蔽 404 分類）を追加。
  - `app.ts` / `web-bff-routes.ts` / `outbox-service.ts` / `retraced-publisher.ts` / 各 Repository へ独立トランザクションおよび `SAVEPOINT` 回復付きの拒否監査を統合し、通常監査書込失敗時は `403`/`404` を維持したまま `security.denial_audit_failed`／`security.auth_login_failed` 運用ログへ退避（`AuditCapacityExceededError` と MCP/期待主体検証の厳格 `503` は維持）。`docs/Project_Profile.md`（`C-02a`）を同期（19 ファイル変更・新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #83 / `83ef148`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）最終確認 **`LGTM` / 差分内 P0/P1/P2: 0 件**、GitHub Codex レビュー **`"Codex Review: Didn't find any major issues."`**（`2c59051`、リトライ `7 / 10`・対応済みインライン 9 件）、`@files/api-oltp` 単体 **29 ファイル / 303 テスト**・PG 18 統合 **22 ファイル / 133 テスト**（`denial-login-audit.pg.test.ts` 含む）・`oltp:verify:entry-writes --summary --check-base` **68/68**・`C-12d` AST 発見 **693 件**（`audit: 131 / authz: 390 / worker_cli_guard: 172`、除外 9 件、診断 0；PR #83 差分後の隔離ミューテーション再実行は `NOT RUN`）。
  - **既存 HEAD 由来の後続送り項目（PR #83 外）**: API トークン作成の隠蔽 404 分類（`P2-11` / `P2-12`: トランザクション内原認可結果の捕捉設計）、MCP `persistDenied()` 検証済みリクエスト ID メタデータ、`MAX_AUDIT_TARGET_IDS = 2_000` と backfill/prune バッチ上限整合、`folder-ai-policy-repository.ts:1091` 退避保証対象外。
- [x] **Issue #47 PR 1/2 — `C-06d` 楽観的並行制御・前提条件契約（95 ルート・Migration `0020_concurrency_versions`・`entry-writes 68→64`）（PR #84 / `821d8f6`、`Part of #47`・Wave 1 Step 3 PR 1/2 完了）**
  - 一元並行制御契約台帳 `apps/api-oltp/src/security/concurrency-contracts.ts`（`REQUEST_CONTRACTS` 非免除更新 95 ルートを `version_required` 34 / `precondition_fixed` 26 / `tx_latest_only` 11 / `create_or_append` 24 に分類）および契約 Runbook [oltp-optimistic-concurrency-contract.md](runbooks/oltp-optimistic-concurrency-contract.md) を追加。
  - `0020_concurrency_versions.ts`（`folders.ai_policy_generation`・`permissions.version` の非破壊追加、単一アトミック `DO` ブロックでの `folder_ai.policy_deleted` 監査ログ最大世代バックフィル・既存再作成行補正・未完了 Sync セッション `expected_sha256_required` 補正、`FORCE RLS` 47 テーブル維持）、無変更保証付き `400 EXPECTED_VERSION_REQUIRED` / `409 VERSION_CONFLICT` / `409 BASE_VERSION_CONFLICT`、権限削除→再付与 ABA 防止（`expectedPermissionId` + `expectedVersion`）、`upload-put`/チャンク再送の同一内容 `200` 冪等・異内容/部分チャンク `409` 競合意味論、`recordFileUpdatedSyncChangeInTx` 抽出による `entry-writes` 単調減少（**`68 → 64`**）、および `FileDropzoneUploader` `< 100 MiB` ドロップ時基準版取得・Edge `>= 100 MiB` multipart 共存を実装（新規依存 **0 件**）。
  - **検証（PR #84 / `821d8f6`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e` 11/11）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）最終確認 **`LGTM`**、GitHub Codex レビュー承認（`"Codex Review: Didn't find any major issues."` on `b76b3e9`）、`@files/api-oltp` 単体 **30 ファイル / 310 テスト**・PG 18 統合 **23 ファイル / 134 テスト**（`optimistic-concurrency.pg.test.ts` 追加）・`@files/web` 単体 **366/366 PASS**・`oltp:verify:entry-writes --summary --check-base` **64/64**（`68 → 64` 単調減少、`regressions=0`）。
- [x] **Issue #47 PR 2/2 — Web 4 画面 `409`/`400` 競合再読込・明示的再適用 UI（PR #85 / `2836da9`、`Closes #47`・Wave 1 Step 3 完了）**
  - `PermissionsModal`・ファイル詳細/メタデータ編集・`NobitaNoteEditor`・`/admin/governance`（Draflow 承認/詳細キャンセル）で `409 VERSION_CONFLICT` / `400 EXPECTED_VERSION_REQUIRED` 発生時に最新状態を自動再読込しつつ未保存編集を保持し、明示的操作でのみ再適用する UI、および `FileDropzoneUploader` `< 100 MiB` 基準版送信・Edge `>= 100 MiB` multipart 共存回帰テストを実装（新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` 47 テーブル維持）。
  - **検証（PR #85 / `2836da9`）**: CI **4/4 `SUCCESS`**（`oltp-web-e2e` **11/11 PASS**）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R23 **`LGTM`**（0 P0 / 0 P1 / 0 P2 / P3×1）、GitHub Codex レビュー **`"Codex Review: Didn't find any major issues. Hooray!"`**（`1a70f23`、リトライ 2/10）、`@files/web` 単体 **401/401 PASS**。
- [x] **Issue #46 PR 1/2 — `C-03b` テナント別社外共有期限方針・全入口期限強制・早期失効（Migration `0021_external_share_expiry`・`entry-writes 64→58`）（PR #86 / `e14af02`、`Part of #46`・Wave 1 Step 4 PR 1/2 完了）**
  - `0021_external_share_expiry.ts`（`tenant_policies.external_share_expiry_mode`［既定 `'required'`］/`external_share_max_expiry_days`・`permissions.expires_at`/`reactivated_at` を非破壊追加、`tenant_policy_change_history` を新設し **`FORCE RLS` 47 → 48 テーブル**、新規依存 **0 件**）および契約 Runbook [oltp-external-share-expiry-contract.md](runbooks/oltp-external-share-expiry-contract.md) を追加。
  - `required`/`optional`/`disabled` 3 モード・`permissionNotExpiredSql` 全入口強制・`REQUEST_CONTRACTS` **180 契約**・`concurrency-contracts` **102 ルート**・緩和理由の `audit_logs` 分離永続化・ゴミ箱内権限の早期失効・`reactivated_at` 復元再有効化検知・`POST /api/share-grants/:grantId/revoke` を実装。`apps/web` 管理・共有 UI は PR 2/2（`Closes #46`）へ分離。
  - **検証（PR #86 / `e14af02`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R17 **`LGTM`**（0 P0 / 0 P1 / 0 P2 / P3×1）、GitHub Codex レビュー **`has_any_findings: false`**、`@files/api-oltp` 単体 **31 ファイル / 319 テスト**・PG 18 統合 **24 ファイル / 149 テスト**・`oltp:verify:entry-writes --summary --check-base` **58/58**（`64 → 58` 単調減少、`regressions=0`）・`C-12d` AST **722 件**（`audit: 134 / authz: 416 / worker_cli_guard: 172`、除外 9 件、診断 0）・PR #86 変更対象 16 ファイル隔離ミューテーション **436/436 KILLED**（未変更 `denial-audit-repository.ts` の PR #83 由来 6 件は既存残債として明記）。
- [x] **Issue #46 PR 2/2 — `apps/web` テナント社外共有期限方針 UI・`PermissionsModal` 期限/再有効化フロー・有効グラント一覧＆早期失効・厳格 CSP Chromium E2E（PR #87 / `3682b5d`、`Closes #46`・Wave 1 Step 4 完了）**
  - `/admin/governance` にテナント社外共有期限方針設定・影響プレビュー・一括適用・変更履歴・有効な `external_partner` 社外共有グラント一覧＆早期失効 UI（`GET /api/admin/external-share-grants` 追加、`REQUEST_CONTRACTS` **181 契約** / Web 専用 `/api/*` **73 ルート** / `concurrency-contracts` **102 ルート**）を追加し、`PermissionsModal` に期限入力・再有効化ワークフローを統合（変更 **22 ファイル**・新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` **48 テーブル維持**・`apps/api` 変更 **0 件**）。
  - `e2e/oltp-external-share-expiry.spec.ts`（3 シナリオ、CI `TZ=UTC` vs Chromium `Asia/Tokyo` の時差補正修正 `d431277` 含む）を追加。非ブロッキング P3 1 件（R8）は残余リスクとして記録。
  - **検証（PR #87 / `3682b5d`）**: CI **4/4 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e` **14/14 PASS**）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R8 **`0 P0 / 0 P1 / 0 P2 / 1 P3`**、GitHub Codex レビュー **`has_any_findings: false`**、`@files/web` 単体 **417/417 PASS**・`@files/api-oltp` 単体 **31 ファイル / 319 テスト**・PG 18 統合 **24 ファイル / 150 テスト**・`oltp:verify:entry-writes --summary --check-base` **58/58**（`regressions=0`）・`C-12d` AST **726 件**（`audit: 134 / authz: 420 / worker_cli_guard: 172`、除外 9 件、診断 0）・変更対象 `governance-repository.ts` 隔離ミューテーション **104/104 KILLED**。
- [x] **Issue #63 PR 1/2 — `C-07b` 共有設定 5 ルート冪等化・永続 `operation_idempotency`・ライブ再投影・Web モーダル世代/通知安全化（PR #88 / `bf4d9e6`、`Part of #63`・Wave 1 Step 5 PR 1/2 完了）**
  - 対象 5 ルート（`POST /api/permissions`, `PATCH /api/permissions/:permissionId`, `DELETE /api/permissions/:permissionId`, `POST /api/share-grants/:grantId/revoke`, `POST /v1/oltp/governance/share-grants/:grantId/revoke`）に `Idempotency-Key` を必須化（JSON 3 ルートは body `idempotencyKey` も受理）し、同一トランザクション・グローバルロック順で `operation_idempotency` を永続化。リプレイ時は現在 DB 状態を再投影（`currentState: 'active' | 'deleted'`、`Idempotency-Replayed: true`）し、権限なし／削除済み／別アクター・別操作・ID 不一致時は oracle-free `404`、ゴミ箱内権限への `DELETE` リプレイ拒否時の hidden-404 監査保持および生存行×確定済み `permission.revoke` 共存時の `409 IDEMPOTENCY_CONFLICT` fail-closed を実装。
  - `apps/web` の `sharing.ts`・`AdminExternalShareExpirySection.tsx`・`use-permissions-modal.ts` で論理操作単位の `Idempotency-Key` 固定・スナップショット削除、`useCallback` ラップ済み下書き setter による `inviteDraftGenRef` 進行、`handleGrant`/`handleRevoke` 成功時の旧下書き・旧クロージャ無効化、単一 `activeNoticesRef`（`confirmedByReload` / `clearableOnAck`）2 フラグ通知管理、未確定 conflict 先行表示抑止、世代検証後 prune、および HTTP 200 owner 別降格破棄を実装（変更 **25 ファイル**・新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` **48 テーブル維持**・`apps/api` 変更 **0 件**）。
  - **検証（PR #88 / `bf4d9e6`）**: CI **4/4 一発 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e` **14/14 PASS**）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R9 **`LGTM`**（`0 P0 / 0 P1 / 0 P2 / 1 P3`、非ブロッキング `R9 (a)(iii)` テスト補強候補のみ見送り）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/web` 単体 **424/424 PASS**・`@files/api-oltp` 単体 **32 ファイル / 324 テスト**・PG 18 統合 **25 ファイル / 155 テスト**・`oltp:verify:entry-writes --summary --check-base` **58/58**（`regressions=0`）・`C-12d` AST **732 件**（`audit: 134 / authz: 426 / worker_cli_guard: 172`、除外 9 件、診断 0）・変更対象 `permission-repository.ts` 隔離ミューテーション **34/34 KILLED**。

- [x] **Issue #63 PR 2/2 — `C-07b` 102 ルート冪等契約台帳・Runbook・残 5 系統 8 ルート `Idempotency-Key` 必須化・`entry-writes 58→55`・Web 4 画面論理操作キー固定（PR #89 / `03030ca`、`Closes #63`・Wave 1 完了）**
  - 一元冪等契約台帳 `apps/api-oltp/src/security/idempotency-contracts.ts`（102 ルート 1:1 整合: `idempotency_key_required` 13 / `domain_key_required` 6 / `idempotency_key_optional_or_unique` 8 / `cas_version_guarded` 33 / `state_transition_or_unique_guarded` 26 / `read_only_or_stateless_or_reconcile` 16）、契約 Runbook [oltp-idempotency-contract.md](runbooks/oltp-idempotency-contract.md)、および共通ヘルパー `idempotency-repository.ts` を追加し、`docs/Project_Profile.md`（`C-02a`）を同期。
  - 残 5 系統 8 HTTP ルート（Notes 添付 2・Legal Hold・保持方針・API トークン 2・SCIM トークン 2）へ `Idempotency-Key` 必須化（JSON 4 ルートは body `idempotencyKey` も受理）・`FOR SHARE` ライブ主体再検証・平文秘密非保存（`{ tokenId }` のみ）・曖昧 COMMIT ロック直列化検証（`SET LOCAL lock_timeout = '2000ms'`）・削除済み対象 exact-match リプレイ保護・共有 `operation_id`（idem/audit/outbox）を適用し、`uploadNoteAttachmentWithStore` 抽出により `C-02b` ベースラインの `note_attachments` 3 件を全引退（**`58 → 55`**）。
  - `apps/web` に `idempotency-intent.ts` / `use-idempotent-intent.ts` を追加し、`NobitaNoteEditor`（中断/世代フェンス）・`AdminLegalHoldsSection`・`AdminScimTokensSection`・`AdminWebhooksTokensSection`（`'expired'` リプレイ通知）で論理操作単位の `Idempotency-Key` 固定を実装（変更 **46 ファイル**・新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` **48 テーブル維持**・`apps/api` 変更 **0 件**）。
  - **検証（PR #89 / `03030ca`）**: CI **4/4 一発 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e` **14/14 PASS**）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R4 **`LGTM`**（`0 P0 / 0 P1 / 0 P2 / 2 P3` 非ブロッキング見送り）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/web` 単体 **431/431 PASS**・`@files/api-oltp` 単体 **32 ファイル / 325 テスト**・PG 18 統合 **26 ファイル / 166 テスト**（`idempotency-routes.pg.test.ts` 9 件追加）・`oltp:verify:entry-writes --summary --check-base` **55/55**（`58 → 55`、`regressions=0`）・`C-12d` AST **734 件**（`audit: 134 / authz: 428 / worker_cli_guard: 172`、除外 9 件、診断 0、対象 5 リポジトリ **105/105 KILLED**）。

- [x] **Issue #44 PR 1/2 — `C-07a` アップロード経路のストレージ I/O トランザクション分離・`no-tx-io` AST ガード・`entry-writes 55→28`（PR #90 / `dbd5c92`、`Part of #44`・Wave 2 Step 1 PR 1/2 完了）**
  - `db/connection.ts` に `AsyncLocalStorage` トランザクション文脈追跡（`COMMIT`/`ROLLBACK` 完了まで有効・exit 後解除）を追加し、FS/S3 オブジェクトストアのアップロード・GC・削除・HEAD・添付メソッドへ `assertOutsideDbTransaction` を強制（配送経路 `getObjectSlice` は PR 2/2 で有効化予定）。
  - 静的 AST ガード `oltp:verify:no-tx-io`（`scripts/lib/no-tx-io-guard.{mjs,d.mts}`, `scripts/verify-no-tx-io.mjs`, CI ゲート、`Project_Profile.md` `C-02a` 台帳登録）を追加し、PR 2/2 対象の配送 6 箇所（`downloadSyncChunk` 4 + `handleFileContent` 2）を厳密な呼び出し署名で暫定許可リスト固定。
  - OLTP Sync チャンクアップロード・Sync コミット・Web BFF `upload-complete`・Notes 添付アップロードを 3 フェーズ TX 外 I/O へ移行し、`storage_blob_deletions` リース／バッチ tombstone による永続 GC 回収、分類拒否監査 TX と abort/GC TX の分離、Phase 3 `upload_operations` 状態・セッション一致ロック検証（`409 UPLOAD_SESSION_CLOSED`）を実装。`C-02b` ベースラインを **`55 → 28`**（`regressions=0`）へ削減（新規依存 **0 件**・新規マイグレーション **0 本**・`FORCE RLS` **48 テーブル維持**・`apps/api` 変更 **0 件**）。
  - **検証（PR #90 / `dbd5c92`）**: CI **4/4 一発 `SUCCESS`**（`rust-content-engine`, `control-plane-adapter`, `oltp-pg-foundation`, `oltp-web-e2e`）、ホストローカル Codex CLI（`gpt-6.3-astra` / `--effort high`）R11 **`LGTM`**（`0 P0 / 0 P1 / 0 P2 / 3 P3` 非ブロッキング）、GitHub Codex レビュー **`has_any_findings: false`**（リトライ 0 回）、`@files/api-oltp` 単体 **33 ファイル / 345 テスト**・PG 18 統合 **27 ファイル / 190 テスト**（`storage-tx-isolation.pg.test.ts` 23 件追加）・`oltp:verify:no-tx-io --summary` **64/6（違反 0）**・`oltp:verify:entry-writes --summary --check-base` **28/28（`55 → 28`）**・`C-12d` AST **731 件**（`audit: 134 / authz: 425 / worker_cli_guard: 172`、除外 **13 件**、診断 0、`cas` 10/10・`note` 16/16・`sync` 53/53 KILLED）。

### 未完了バックログ（残課題）

- [ ] **Composable Core Standard 改善要望 Wave 2〜4（Issue #44 PR 2/2 配送経路分離〜）＆ Issue #69 段階移設（`28 → 0`）**: GitHub Issues にて管理（Wave 1 `#49`/`#45`/`#47`/`#46`/`#63` および `#44` PR 1/2 完了）。
- [ ] **Issue #3 AC #5（`apps/web` 管理画面 UI）**: フォルダ別 AI ポリシー管理 UI の実装・検証。
- [ ] **本番同等 Staging 規模 PITR 復元訓練 ＆ 実外部サービス接続検証**: 大規模 DB での物理復元 RTO/帯域再計測、および実リモート HTTPS R2/S3・実 Okta/Entra ID・実 LLM/Ollama 接続確認（必要に応じた API トークン / CAS / Legal Hold Web UI）。
