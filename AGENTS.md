# AGENTS.md — Files プロジェクト開発規約

本ファイルは Composable Architecture 共通開発規約 v0.1（正本: `/Users/tsinfra/Library/Mobile Documents/com~apple~CloudDocs/ObsidianVault/Dev/0.Common/Composable Architecture Standard/AGENTS.md`）を `Files` リポジトリ向けに具体化したものである。

## 1. 着手時

1. PO の依頼、対象 branch/HEAD（基準 `main`: `ff4794f`）、本 `AGENTS.md`、[Project_Profile.md](docs/Project_Profile.md)、[ADR 一覧](docs/adr/README.md)、[roadmap-v2.md](docs/roadmap-v2.md)、未完了 Issue・進行中変更を確認する。
2. 共通標準の規範本文（`architecture/01_Standard.md`）と対象領域の詳細標準・責務分担・受入チェックリスト（`adoption/12_Acceptance_Checklist.md`）を確認する。
3. [Project_Profile.md](docs/Project_Profile.md) で適用 Profile（目標 `Enterprise OLTP` vs 現行 `Edge`）、採用部品、データ正本、入口、対象受入 ID（`AC-xx`）を把握する。
4. 変更を `1 Issue = 1 delta` の検証可能な単位に分ける。完了済み Phase を不要にやり直さない。

## 2. 必須設計判断（Files 固有境界を含む）

- **2 言語ハイブリッド固定（ADR-0002）**: Control Plane / Web UI / 自作部品統合は **TypeScript (ESM)**、重いバイナリ・コンテンツ処理（ZIP 圧縮、OOXML/PDF 抽出、線形時間 DLP、将来のデスクトップ同期クライアント/CLI）は **Rust** とする。Go 等第 3 言語の追加には独立 ADR を要する。
- **Control Plane の目標プロファイル（ADR-0001）**: 目標プロファイルは `Enterprise OLTP`（**Node.js LTS + PostgreSQL + Kysely + S3 互換/R2 + pg-boss/Outbox**、HTTP は `Hono` 継続）とする。既存の `Cloudflare Workers + D1`（Edge Profile）はカットオーバー完了まで既存試験の維持範囲で共存させ、無関係な破壊を混ぜない。
- **Reuse First / Business First / Finish Before Expand**: 既存 OSS の公開 API を優先し、不必要な Fork や共通 Kit、形式的なリファクタリングを行わない。`ApplicationKit` は文書・契約・レシピであり必須ランタイムではない。
- **ホストが正本・最終認可を所有（SEC-01 / ARC-01）**: `Files` ホストが業務データの正本、認証済み主体、最終認可、業務 commit、外部副作用、監査の意味を所有する。HTTP / MCP / Draflow / Worker / Rust Content Engine / WOPI / SCIM すべての入口で強制する。
- **Composable ツールの適用境界（ADR-0003）**:
  - **TimelineKit**: `OBS-01` に従い `audit_logs` の直接返却を廃止し、利用者向け活動投影 + `accessVersion` + 永続冪等性キーで統合する。
  - **AccessKit**: 現行 `strict/1` + `provider-casl` を維持し、フォルダ階層 Closure Table / 8-role capability / `path` トラバース認可を CASL へ無理に押し込まない。平坦管理リソース認可・`protector-json`・`enforcement` として既存フォルダ ACL と **AND 合成** で適用する。
  - **Nobita**: Box Notes 相当の軽量ネイティブ文書として採用し、Office 忠実編集（Collabora/WOPI）と棲み分ける。文書所属・権限・版は `Files` ホストが所有する。
  - **Draflow**: ガバナンス自動化・承認ワークフローとして採用する。承認済みを業務完了とみなさず、業務 commit と最終認可は必ずホスト Use Case が実行する。汎用 Job Queue の代替にしない。
- **Data Protection と認可の分離（SEC-10 / SEC-12）**: default deny / fail closed / tenant 境界・取得前認可・許可リスト投影・失効・検査済み bytes の配送を守る。DLP で検索前認可や Data Plane 認可を代替しない。`required` 検査プロファイルを `advisory` へ自動格下げしない。
- **原子性と世代整合（DAT-03 / SEC-08）**: 重要な業務更新は認可と競合を制御し、必要な監査・Outbox・操作結果を同じ原子性境界で保存する。権限・Viewer 変更時の古い非同期応答・draft・認可版・cursor・cache を破棄する。

## 3. 開発・試験・権限

- 原則 `1 Issue = 1 delta`。無関係な整形、rename、依存更新、契約変更を混ぜない。
- **入口追加・変更時の台帳同期（`C-02a`）**: `apps/api-oltp` の HTTP ルート（`/api/*`・`/v1/oltp/*`・`/auth/*`・`/scim/v2/*`・内部 API）、MCP ツール、バックグラウンドジョブ／定時処理、Webhook、即時反映（WebSocket/SSE）、管理画面、または運用者コマンド／CLI を新設・変更・廃止する際は、同一の変更単位で [Project_Profile.md](docs/Project_Profile.md) の入口一覧（認証方式・操作範囲・確認版）を更新する。API トークン許可ルートを変更する場合は [oltp-api-tokens-contract.md](docs/runbooks/oltp-api-tokens-contract.md) および `API_TOKEN_ROUTE_SCOPE_MATRIX` とも一致させる。
- **テーブル追加・変更時の正本台帳同期（`C-01a`）**: `apps/api-oltp` の DB マイグレーションでテーブルを新設・変更・廃止する際は、同一の変更単位で [Project_Profile.md](docs/Project_Profile.md) の正本一覧および DB 全テーブル 3 分類（業務データの正本／正本から作り直せるもの／それ以外・確認版）を更新する。
- **ミューテーション検証の実行時期（`C-12d`）**: `apps/api-oltp` の認可チェック・監査記録・ワーカー／CLI 起動ガードを変更する PR およびリリース前検証時は `pnpm oltp:verify:mutations`（または `--category audit|authz|worker_cli_guard`）を隔離環境で実行し、見逃し 0 件を確認する（CI ではアップロード／共有監査・起動ガード等の単体／PG 回帰試験を毎 PR 実行する）。
- 新規依存（npm / Cargo クレート）は採否 ADR または Issue 記録、固定版 / lockfile、license、SBOM、security review を伴う。
- 承認済みの隔離環境・合成データ（ローカル PostgreSQL / Colima コンテナ / synthetic tenant）で検証する。実資格情報・本番データ・外部公開・承認外の `git push` を行わない。
- 変更に応じて単体・property / 負の試験・実 DB / 実配布物 / Browser / 競合・障害試験を行う。テスト期待値を変更して不具合を覆い隠さない。
  - TS 系確認: `pnpm typecheck`, `pnpm test`, `pnpm build`（UI 変更時は `pnpm test:e2e` 等）
  - Rust 系確認（Phase 1 以降）: `cargo test`, `cargo clippy -- -D warnings`, `cargo audit`（導入時）
- 実行できない検証は理由を記載し、未実行を pass にしない。性能目標と実測値、対象環境、有限の試験の限界を区別する。

## 4. PO 判断が必要な変更

信頼境界・認可意味論・データ正本、非互換公開契約、重大な依存・ライセンス変更、破壊的 migration、実データや本番/公開操作、承認済み範囲外の大規模再設計。根拠、最小代替、影響、検証、rollback を提示する。

## 5. 完了報告

- Issue / 対象 commit / 変更内容と非対象
- 適用標準 ID・受入 ID（`AC-xx`）と結果（`PASS / FAIL / NOT RUN / N/A`）
- 変更した公開契約 / 依存 / ADR、移行と rollback
- 実行 command、対象 runtime / DB / ブラウザ / 外部サービス、証跡
- 独立レビュー・残余リスク・未解決事項・次 Issue

独立レビューを依頼された場合は先に実装変更を行わない。コードや具体的反例を根拠とし、事実 / 推定 / 提案、実行済み / 静的判断、確認済み / 未読を明確に区別する。
