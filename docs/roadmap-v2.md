# Files 再構築ロードマップ v2（Composable Architecture Standard v0.1 準拠）

本ロードマップは `1 Issue = 1 delta` の原則に基づき、Phase 0〜4 を検証可能な単位で進行するための計画である。各 Issue は対象受入 ID（`AC-xx`）の負の試験・実環境試験を伴って完了とする。

---

## Phase 0: Design Gate（設計・規約・境界の固定） — 本ブランチ対象

- [x] `AGENTS.md`（プロジェクト固有開発規約）の作成
- [x] `docs/Project_Profile.md`（プロファイル・正本・信頼境界・Fit & Gap）の作成
- [x] `docs/adr/0001-enterprise-oltp-control-plane.md`（Node.js LTS + PG + Kysely 方針）
- [x] `docs/adr/0002-rust-content-engine-boundary.md`（TS + Rust 2 言語 & Content Engine 分離）
- [x] `docs/adr/0003-composable-tools-adoption.md`（4 ツールの採用境界）
- [x] `docs/roadmap-v2.md`（本計画）の作成
- **Gate 通過条件**: `AC-01`, `AC-02`（Design Gate）および PO 承認。

---

## Phase 1: Rust `files-content-engine` の切り出し（最小の多言語縦断スライス）

現行 `apps/api` で最もボトルネックとリスクが高い純 TS バイナリ/スキャン処理（ZIP・OOXML/PDF 抽出・DLP）を独立した Rust サービスへ再実装し、単体品質と TS との比較実測を示す。

### Issue 1.1: Cargo workspace・HTTP/UDS スケルトン・契約 Schema 整備
- `services/content-engine`（Cargo workspace）を新設し、バージョン管理された JSON/HTTP API 契約（`/health`, `/v1/zip`, `/v1/extract`, `/v1/dlp/scan`）とサイズ/タイムアウト上限を定義する。
- `Cargo.lock` 固定、採用クレート（例: `axum`, `tokio`, `serde`, `zip`, `regex`, `sha2` 等）のライセンス・SBOM・`cargo clippy -- -D warnings` を CI/ローカルスクリプトへ組み込む。
- **検証**: `AC-03`, `AC-39`, `AC-40`（契約スキーマ整合・起動・ヘルスチェック）。

### Issue 1.2: ストリーミング ZIP ビルダー（DEFLATE 対応）と負の試験
- 現行 [zip-builder.ts](../apps/api/src/services/zip-builder.ts)（STORE のみ・100MiB 上限）を置き換え可能な Rust ストリーミング DEFLATE ZIP 生成を実装する。
- Zip-Slip（パストラバーサル）、ヌルバイト、重複パス、エントリ数/展開後サイズ上限、破損入力に対する厳格ガードを実装する。
- **検証**: `AC-18`, `AC-41`（負の試験 + 現行 TS 実装との実行時間・ピークメモリ比較ベンチマーク）。

### Issue 1.3: OOXML / PDF テキスト抽出 + 線形時間 DLP スキャナ
- 現行 [ooxml-text-extractor.ts](../apps/api/src/services/ooxml-text-extractor.ts)（5MiB 上限）と [dlp-scanner.ts](../apps/api/src/services/dlp-scanner.ts)（16KB 制限）を Rust で再実装する（Zip Bomb / 展開率上限 / ネスト深さ制限 / UTF-8 検証 / PDF 抽出対応）。
- Rust `regex` クレート（線形時間マッチング）により ReDoS を構造的に排除し、クレジットカード（Luhn）・マイナンバー（Mod-11）・メール大量検出・テナントカスタムパターンを評価する。
- 検査プロファイル（`not-required | advisory | required`）を実装し、**生 PII 原文を応答やログに一切返さない**構造（ルール名・件数・SHA-256 ダイジェスト封印のみ）を強制する。
- **検証**: `AC-16`, `AC-18`（Zip Bomb・巨大入力・ReDoS 擬似パターン・不正 UTF-8・`required` 時の fail-closed 試験）。

### Issue 1.4: Control Plane アダプタ接続と障害隔離試験
- `apps/api` 側に Content Engine 呼び出しアダプタ（タイムアウト・同時実行上限・サーキット/フォールバック禁止ガード）を追加する。
- `required` 経路では Content Engine 停止/タイムアウト時に 0 bytes で拒否（`advisory` 格下げ禁止）し、同時に通常フォルダ閲覧等の無関係操作が継続することを実証する。
- **検証**: `AC-15`, `AC-16`, `AC-29`, `AC-42`。

---

## Phase 2: Control Plane（Node.js LTS + PG + Kysely）＆ `TimelineKit` / `AccessKit` 統合

### Issue 2.1: Enterprise OLTP 基盤（Node.js LTS + PostgreSQL + Kysely + Outbox）構築
- Docker/Colima 上の実 PostgreSQL に対するスキーマ・マイグレーション・接続ロール（非スーパーユーザー）・Kysely リポジトリ・Transactional Outbox / `pg-boss` 基盤を構築する。
- Closure Table + 8-role capability 認可を PG 上で実装し、単体判定と一覧/検索/COUNT/LIMIT の同値性を実 DB で検証する。
- **検証**: `AC-09`, `AC-20`, `AC-21`, `AC-22`, `AC-24`。

### Issue 2.2: `TimelineKit` 統合と監査・タイムライン分離（`OBS-01` 是正）
- `comments.ts` `/activity` による `audit_logs` 直接参照を廃止し、利用者向け活動投影テーブル/API・opaque cursor・`accessVersion`・永続 `submissionId` 冪等性を実装する。
- `PATCH /api/comments/:commentId` / `DELETE /api/comments/:commentId` における対象アイテム現在アクセス権の再検証漏れを是正し負の試験を追加する。
- `apps/web` の右サイドパネルへ `<timeline-kit>` を Linear 風テーマアダプタ付きで統合し、権限・ビューワー切替時の旧一覧/draft 破棄を検証する。
- **検証**: `AC-04`, `AC-23`, `AC-26`, `AC-34`, `AC-35`。

### Issue 2.3: `AccessKit` 部分統合（平坦管理認可 + `protector-json` + `enforcement`）
- `@accesskit/core` / `provider-casl` / `protector-json` / `enforcement` を実 tarball 経由で組み込み（AND 合成）、平坦管理リソース認可・DTO 許可リスト投影・確定 bytes 配送・epoch 変化時再読込を適用する。
- **検証**: `AC-03`, `AC-05`, `AC-11`, `AC-12`, `AC-13`, `AC-15`, `AC-40`。

### Issue 2.4: `Retraced` + `OpenTelemetry` 監査・可観測性分離
- Outbox からの `Retraced` 配送ワーカー（重複排除・停止時保持・容量監視）と `OpenTelemetry` 計装（機密属性除去・相関 ID）を接続する。
- **検証**: `AC-27`, `AC-28`, `AC-29`。

---

## Phase 3: `Nobita` & `Draflow` 統合（プロダクト拡張）

### Issue 3.1: `Nobita` による `Files Notes`（軽量ネイティブ文書）導入
- `<nobita-editor>` を `Files` ワークスペースに組み込み、文書 JSON（バージョン管理・競合検知・ソフト削除・添付アップロード認可）をホスト側 PG + R2 で永続化する。
- Office 文書（Collabora/WOPI）との棲み分け、XSS 無害化、日本語 IME・アクセシビリティを実ブラウザで検証する。
- **検証**: `AC-34`, `AC-35`, `AC-40`。

### Issue 3.2: `Draflow` によるガバナンス自動化・承認ワークフロー導入
- ファイルアップロード・DLP スキャン結果・分類変更イベントをトリガーに、`@draflow/rules`・Human Task 承認・後続アクション（移動・タグ・共有許可）を連携する。
- 承認証跡（対象版・主体・operation ID）をホスト側で再検証して原子的 commit する境界と、定義版固定・取消競合を検証する。
- **検証**: `AC-23`, `AC-36`。

---

## Phase 4: Rust Data Plane / デスクトップ同期クライアント（発展実験）

### Issue 4.1: `files-sync` CLI / デスクトップ同期エージェント（Rust）
- `/api/sync` と連携する並列チャンク転送・SHA-256 差分同期・ファイル監視クライアントを Rust で構築する。
- **検証**: 認証・失効反映・競合解決・帯域/メモリ実測。

### Issue 4.2: Rust Data Plane Gateway（必要時）
- 署名付き URL だけでは閉じにくい「ダウンロード直前再認可・検査済み bytes のみ配信・動的透かし」を担う Rust ストリームゲートウェイを検証する。
- **検証**: `AC-12`, `AC-16`, `AC-18`, `AC-19`。
