# Files 再構築ロードマップ v2（Composable Architecture Standard v0.1 準拠）

本ロードマップは `1 Issue = 1 delta` の原則に基づき、Phase 0〜4 を検証可能な単位で進行する計画および完了実績記録である（最新基準: `main` @ `3f864f6`, `2026-12-19`）。各 Issue は対象受入 ID（`AC-xx`）の負の試験・実環境試験を伴って完了とする。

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
- **検証**: `AC-04`, `AC-23`, `AC-26`, `AC-34`, `AC-35`（API/PG 側完了。`apps/web` への `<timeline-kit>` 実ブラウザ統合は Phase 5 残課題）。

### [x] Issue 2.3: `AccessKit` 部分統合（平坦管理認可 + `protector-json` + `enforcement`）（PR #14 / `907cd61`）
- `@accesskit/core` / `provider-casl` / `protector-json` / `enforcement` / `dlp`（`0.0.0` vendor tarball）を組み込み、既存フォルダ ACL と **AND 合成**。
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
- **検証**: `AC-34`, `AC-35`, `AC-40`（API/PG 側完了。`apps/web` の `<nobita-editor>` 実ブラウザ IME/A11y 検証は Phase 5 残課題）。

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

## Phase 5: カットオーバー・UI 統合・本番運用準備（未着手バックログ）

Phase 0〜4 のバックエンド・Rust コンポーネントは完了・CI 検証済みだが、以下は未実装／未検証として残っている：

- [ ] **Control Plane カットオーバー & `apps/web` 統合**: 既存 Edge（`apps/api`）から `apps/api-oltp` への切替（OIDC/SCIM 移植含む）および `<timeline-kit>` / `<nobita-editor>` / Draflow 承認 UI の実ブラウザ E2E（IME・A11y・viewer 切替破棄）。
- [ ] **実 S3 互換 / R2 オブジェクトストア接続**: `apps/api-oltp` / `data-plane-gateway` / Content Engine `objectKey` 直接ストリーミング対応（現行 `sync-object-store` のローカル FS ストアからの本番移行）。
- [ ] **任意 Issue 2.5 — Tenant-Scoped CAS（`(tenant_id, sha256)` 重複排除）**: `storage_blobs` テーブルと GC（Legal Hold / Retention 連動）。
- [ ] **AI ガバナンス（`AI-01`〜`AI-03`）**: `confidential` データの外部クラウド LLM 送信・fallback 禁止ガードの `api-oltp` 側明文化と負の試験。
- [ ] **大規模性能実測・運用訓練（`AC-25`）**: PostgreSQL 1M ファイルシードでの検索/ACL ベンチ、`files-sync` 帯域・ピークメモリ実測、バックアップ/PITR 復元訓練。
