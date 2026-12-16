# Project Profile — Files（Composable Architecture Standard v0.1）

- Project / owner: `Files`（Box 代替エンタープライズファイル共有・ガバナンス基盤） / PO
- Baseline commit / date: `ff4794f28a82d29dadf4c9f69356214ac8edbe19`（`main`） / `2026-12-16`
- Product scope / user groups / data classifications:
  - 対象規模目標: 100TB / 1,000 ユーザー規模、日本語 UI・IME 対応・キーボードファースト操作（[PRODUCT.md](../PRODUCT.md)）
  - 主体種別（[apps/api/src/types/api.ts](../apps/api/src/types/api.ts)）: `UserRole`（`sys_admin | sec_admin | member`）、`UserType`（`member | guest`）、`AdminCapability`（15 種）、`ResourceRole`（8 種非全順序モデル: `owner | co_owner | editor | viewer_uploader | previewer_uploader | viewer | previewer | uploader`）
  - 機密区分（`ClassificationLabel`）: `unset | confidential | internal | public`
- Development status:
  - 現行 Edge 実装（Cloudflare Workers + D1 + R2 + DO + Queues + Next.js）: `in progress`（実験実装・機能一式あり）
  - Enterprise OLTP 移行 / Rust Content Engine / Composable 4 部品統合: `planned`（Phase 0 Design Gate 完了後に段階実証）
- Local verification environment（2026-12-16 実測）:
  - Apple Silicon Mac Studio / Node `v26.13.0`（本番・CI 標準は Node.js LTS と別途明記）、pnpm `10.34.9`、rustc `1.97.1`、cargo `1.97.1`、Docker `28.4.0`（Colima `aarch64` 稼働中）、空き容量 `2.2Ti`

---

## 1. Deployment profiles

| Profile | 適用機能 / 対象環境 | 実行版 / DB / driver / 外部サービス | 対応・未検証 |
|---|---|---|---|
| **Enterprise OLTP（目標主軸 / ADR-0001）** | Control Plane 全 API（認証・権限・検索・同期・監査・ガバナンス・MCP・Draflow Adapter）、Web UI | Node.js LTS（ESM/pnpm）、PostgreSQL + Kysely、S3 互換 / Cloudflare R2、`pg-boss` / Outbox、`Retraced`、`OpenTelemetry`、Rust `files-content-engine`（UDS/HTTP）、Collabora / WOPI | **Planned**（Phase 1〜3 で縦断構築・実 DB/実プロセス検証予定） |
| **Edge（現行既存 / 移行まで共存）** | 既存の `apps/api` + `apps/web`（OpenNext） | Cloudflare Workers（`compatibility_date: 2026-11-01`）、D1（SQLite 方言）、R2、Durable Objects（`TenantSyncHub`, `FileLockHub`）、Queues（`max_batch_size: 2`）、Workers AI / ローカル LLM | **Existing / Experimental**（Workers Free CPU 10ms・128MB メモリ・ZIP 100MiB/STORE のみ・OOXML 5MiB・DLP 16KB 等の制約あり） |
| **Standalone / Native Client（将来 Phase 4）** | デスクトップ同期クライアント / 高速転送 CLI | Rust ネイティブバイナリ（macOS / Windows 等）、Control Plane HTTP + Data Plane 接続 | **Planned**（Phase 4 以降、別 Issue でプロファイル詳細定義） |

---

## 2. 責務・正本・信頼境界

| データ / 操作 | 正本・責任者 | 認可強制点・更新の確定点 | 派生 / 公開契約 |
|---|---|---|---|
| フォルダ階層・ファイルメタデータ・Closure ACL | `Files` Control Plane DB（目標: PostgreSQL、現行: D1） | `authorization.ts` / `capabilities.ts` の 8-role capability + `path` トラバース判定を全入口 PEP で強制。重要更新は DB トランザクション内で確定 | 検索索引（FTS）、パンくずリスト、フロントエンド DTO（許可リスト投影対象） |
| オブジェクト実体 bytes・バージョン | S3 互換 / Cloudflare R2 + DB の `file_versions` | アップロード完了・復元・削除の確定点は Control Plane DB トランザクション。署名付き URL / Data Plane 配送前に期限・対象版を強制 | サムネイル、ZIP アーカイブ、抽出テキスト（派生データ） |
| Identity・Session・API Token・SCIM | ホストセッション DB / IdP（OIDC）/ SCIM 2.0（`apps/api/src/index.ts`） | `sessionAuthMiddleware` / `scimAuthMiddleware` / `apiTokens`。`userType === 'guest'` は内部向け経路から隔離。`issuer + subject` 紐付けと失効 SLA を管理 | `AuthUser` / `IdentityContext` |
| 会話コメント・利用者 Timeline | `item_comments` + 独立した利用者向け活動投影（Phase 2 で `TimelineKit` 統合） | ホストが `verifyItemTargetAccess` 等で可視集合生成・`accessVersion`・cursor 検証・`submissionId` 冪等性を強制。SDK は DTO 検証と世代破棄を担当 | `<timeline-kit>` 向け公開 DTO（**現状 Gap**: `comments.ts` `/activity` が `audit_logs` を直接参照しており `OBS-01` 違反） |
| 監査イベント・長期保全 | 発生時はホスト DB トランザクション内の Outbox / `audit_logs` → 配送先 `Retraced` | 業務 commit と同一原子性境界（Outbox）で永続記録。拒否・認証失敗は判定入口で独立記録 | `Retraced` 保管イベント。`audit_logs` を利用者 Timeline に流用しない |
| ガバナンス承認・自動化ワークフロー | 業務状態はホスト DB、ワークフロー実行/待機は `Draflow` ストア | ホスト Use Case が実行主体・認可・対象版束縛を検証し業務 commit を確定。`Draflow` はルール評価・順序・待機のみ所有 | 承認タスク DTO / 実行ログ |
| ネイティブ文書（Files Notes） | ホスト DB / R2 上の文書 ID・版、編集形式は `Nobita` JSON | ホストが所属・権限・版競合・添付アップロード認可・ゴミ箱を所有。Office 編集は `Collabora / WOPI` が担当 | `Nobita` Web Component (`<nobita-editor>`) への許可済み文書 DTO |
| コンテンツ解析・ZIP 生成・DLP スキャン | **Rust `files-content-engine`（ADR-0002）** | Control Plane から事前認可済みオブジェクト参照を受け取り、`not-required / advisory / required` プロファイルに従って検査・変換。`required` 失敗時は配送 0 | 封印済み ZIP / 抽出テキスト抜粋 / マッチ件数・ルール名のみの証拠（生 PII 出力・ログ禁止） |

- **入口一覧（`apps/api/src/index.ts` 確認済み）**: HTTP REST（`/api/*`, `/auth/*`, `/api/s/*`, `/api/fr/*`, `/api/storage/*`）、WOPI Host（`/wopi/*`）、SCIM 2.0（`/scim/v2/*`）、Durable Objects（`TenantSyncHub`, `FileLockHub`）、Queue Consumer（`classification-consumer`）、Cron（`maintenance-cron`）。将来追加: MCP Server（公式 TS SDK）、Draflow Trigger/Action Adapter、Rust `files-content-engine` 内部契約。
- **現状要精査の信頼境界**: [comments.ts](../apps/api/src/routes/comments.ts#L455-L558) の `PATCH /api/comments/:commentId` および `DELETE /api/comments/:commentId` において、コメント作成者・管理者チェックはあるが対象アイテム（ファイル/フォルダ）への現在アクセス権・削除済み状態の再検証が見当たらない（Phase 2 で負の試験とともに是正）。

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

### 採用承認・統合予定（Phase 1〜3 で個別 ADR/Issue・consumer 試験後に確定）
| OSS / 自作部品 | 配布元 / 状態 | 用途 / 適用境界 | 未確認事項（着手時確認） |
|---|---|---|---|
| Rust `files-content-engine` | リポジトリ内 `services/content-engine`（新設予定） | ZIP(DEFLATE)・OOXML/PDF 抽出・線形時間 DLP | 使用クレート（`zip`, `regex`, `axum` 等）の版・ライセンス・SBOM は Phase 1 Issue 1.1 で確定 |
| `Kysely` + `pg` + `pg-boss` | npm（予定） | PostgreSQL クエリビルダー・Transactional Outbox / Job | Phase 2 で導入版・ライセンス・transaction boundary 実証 |
| `Retraced` + `OpenTelemetry` | OSS / コンテナ（予定） | 監査保管検索 / テレメトリー（業務認可と独立） | 構成 profile・長期保全（Object Lock 等）は Phase 2 で設計 |
| `TimelineKit` | `TommyKammy/TimelineKit` | コメント・活動・タスク履歴 UI/Controller | 実 tarball 互換・Shadow DOM CSS 変数適合（Phase 2） |
| `AccessKit` | `TommyKammy/AccessKit` | 平坦管理認可・`protector-json`・`enforcement`（AND 合成） | PG/Kysely adapter 進捗と tarball consumer 試験（Phase 2） |
| `Nobita` | `TommyKammy/Nobita` | 軽量ネイティブ文書（Files Notes） | 現行版 JSON スキーマ・アップロードアダプタ接続（Phase 3） |
| `Draflow` | `TommyKammy/Draflow` | ルール評価・承認・自動化ワークフロー | Rules/Approval/State の最新 HEAD 完成度確認（Phase 3） |

---

## 4. Fit & Gap（現行 `Files` 対 Composable Architecture Standard v0.1）

| 標準ID | 現行根拠 | 判定 | 受入ID / ADR / Phase | 優先度 |
|---|---|---|---|---|
| `ARC-01` / `ARC-03` | Route ハンドラ（例: `comments.ts`）に SQL・業務更新・通知が混在。Workers 環境型に直接依存 | **Architectural Change** | `AC-01`, `AC-03` / ADR-0001 / Phase 2 | High |
| `ARC-02` / `ARC-05` | 現在は単一 TS API 内に重いバイナリ処理を内包 | **Architectural Change** | `AC-02` / ADR-0002, ADR-0003 / Phase 1 | High |
| `ARC-08` | 実験機能・制限（100MiB/5MiB/16KB）がコードコメントのみ | **Minor Adjustment** | `AC-03` / 本 Profile / Phase 0（解消開始） | High |
| `DAT-01` / `DAT-02` | Cloudflare Workers + D1（SQLite 方言）を全面採用 | **Architectural Change** | `AC-20`, `AC-21` / ADR-0001 / Phase 2 | High |
| `DAT-03` / `DAT-04` | `audit.ts` の `DB.batch()` は原子性良好だが、外部配送 Outbox・論理 operation ID・結果照合が未統一 | **Minor Adjustment** | `AC-22`, `AC-23`, `AC-24` / ADR-0001 / Phase 2 | High |
| `DAT-05` / `DAT-06` | バックアップ・復元訓練、RPO/RTO、PG `pg-boss` 設計が未定義 | **Needs Validation** | `AC-24`, `AC-25` / ADR-0001 / Phase 2 | Medium |
| `SEC-01`〜`SEC-08` | 8-role ACL・Closure Table・ゲスト分離は実装済みだが、`comments.ts` `PATCH/DELETE` の対象再認可欠落懸念、cursor/epoch 強制・`AccessKit` bound projection 未導入 | **Needs Validation** | `AC-04`〜`AC-13` / ADR-0003 / Phase 2 | High |
| `SEC-09` / `SEC-13` / `SEC-14` | SCIM・OIDC・SIEM AES-GCM 暗号化あり。Secrets ローテーション・管理入口網羅検査は要記録 | **Needs Validation** | `AC-14`, `AC-19` / Phase 2 | Medium |
| `SEC-10` / `SEC-11` / `SEC-12` | `dlp-scanner.ts` (16KB)、`zip-builder.ts` (100MiB STORE)、`ooxml-text-extractor.ts` (5MiB) が TS 実装。`required/advisory` プロファイル・確定 bytes 封印が未分離 | **Architectural Change** | `AC-15`, `AC-16`, `AC-18` / ADR-0002 / **Phase 1** | **Highest** |
| `OBS-01` / `OBS-02` / `OBS-03` | `comments.ts` `/activity` が `audit_logs` を直接返却（`OBS-01` 違反）。`Retraced`・`OpenTelemetry` 未導入 | **Architectural Change** | `AC-26`, `AC-27`, `AC-28` / ADR-0003 / Phase 2 | High |
| `OPS-01` / `OPS-02` | 外部依存（Rust engine, Collabora, LLM, Retraced）停止時の劣化運転契約・SLO・Runbook が未整備 | **Needs Validation** | `AC-29`, `AC-42` / Phase 1〜2 | Medium |
| `AI-01` / `AI-02` / `AI-03` | `LOCAL_LLM_BASE_URL` と `WORKERS_AI_MODEL` 切替あり。`confidential` データの外部モデル送信/フォールバック禁止ガードを要明文化・検証 | **Needs Validation** | `AC-30`, `AC-31`, `AC-32` / Phase 3 | Medium |
| `UI-01` / `UI-02` | 日本語 IME・キーボード・アクセシビリティ基盤あり。viewer/access 変更時の世代破棄と Web Components 統合試験が未整備 | **Minor Adjustment** | `AC-34`, `AC-35` / ADR-0003 / Phase 2〜3 | Medium |
| `ENG-01`〜`ENG-05` | Vitest・Playwright・pnpm・turbo 整備済み。SBOM・脆弱性検査・契約版管理・ADR 運用は未整備 | **Minor Adjustment** | `AC-38`〜`AC-41` / 本ファイル群 / Phase 0〜1 | Medium |

---

## 5. 例外・移行計画

- **既存資産の継続 / 安定化**: `apps/web`（Linear 風ライト UI・IME・アクセシビリティ）、Closure Table + 8-role capability モデル、WOPI / Collabora 連携、SCIM 2.0 資産は廃棄せず維持・移植する。
- **最初に実証する縦断スライス（Phase 1）**: Rust `files-content-engine` を独立サービスとして新設し、ZIP 生成（DEFLATE）・OOXML/PDF 抽出・ReDoS ゼロ DLP スキャンを実装。現行 TS 実装との性能・メモリ・負の試験（Zip-Slip / Zip Bomb / ReDoS / fail-closed）を比較実証する。
- **必須条件を満たすまで閉じる機能**:
  - Control Plane の `required` DLP 経路が未接続の間、機密区分に応じた外部共有制限は現行ポリシーまたは fail-closed を維持し、検査を自動格下げしない。
  - `AccessKit` の PG 統合・`TimelineKit` の `accessVersion` 強制が完了するまで、新経路を本番公開しない。
- **移行 / rollback / 次の Gate**:
  - Phase 0（本 Design Gate）は文書・ADR 固定のみであり、既存アプリコードへ影響しないためロールバック容易。
  - 次の Gate: **Phase 1 Implementation & Integration Gate**（Rust `files-content-engine` の独立試験 + Control Plane からの実通信試験）。
