# Runbook: `files-content-engine` Control Plane Integration & Fault Isolation (`AC-29` / `AC-42`)

本ドキュメントは `Files` Control Plane（`apps/api`）と Rust `files-content-engine`（`services/content-engine`）間の障害隔離、検査プロファイル、サーキットブレーカ、および復旧手順を定める。

---

## 1. 接続設定・環境変数（`apps/api`）

| 変数 | 既定値 | 制約・説明 |
|---|---|---|
| `CONTENT_ENGINE_BASE_URL` | 未設定 | `http://` または `https://`（資格情報・query/hash 禁止）。未設定時は既存 TS 実装または `not-required`（`AC-15`）で動作 |
| `CONTENT_ENGINE_INTERNAL_TOKEN` | **必須（URL 設定時）** | UTF-8 32 bytes 以上・制御文字禁止。`/v1/*` の `Authorization: Bearer` 認証に使用 |
| `CONTENT_ENGINE_TIMEOUT_MS` | `5000` | `100`〜`300000` ms（`fetch` からボディ読取完了までを `AbortController` で保護） |
| `CONTENT_ENGINE_MAX_BODY_BYTES` | `150994944` (144 MiB) | `1`〜`167772160`（160 MiB。Node.js Control Plane では 100 MiB 生 ZIP 入力まで送信可能。Workers 環境では 128 MiB isolate 保護のため 16 MiB raw / 24 MiB JSON を上限制約とし、`auto` 時は Edge ZIP に自動フォールバック、`required` 時は `413 LIMIT_EXCEEDED`） |
| `CONTENT_ENGINE_MAX_CONCURRENCY` | `8` | `1`〜`256`（Control Plane 側バルクヘッド。超過時は `503 CONCURRENCY_LIMIT`。Edge Profile では Workers isolate 単位でメモリ保持されプロセス間共有されない） |
| `CONTENT_ENGINE_CIRCUIT_FAILURE_THRESHOLD` | `3` | `1`〜`50`（連続可用性障害回数。`400/413/422` の入力起因エラーでは開かない。Cloudflare Workers 上では isolate 単位で揮発するため、継続的なバルクヘッド/サーキット隔離は Phase 2 の Node.js LTS 常駐環境で機能する） |
| `CONTENT_ENGINE_CIRCUIT_RESET_MS` | `15000` | `500`〜`300000` ms（`open` → 単一 `half_open` プローブ遷移の冷却時間） |
| `CONTENT_ENGINE_DLP_PROFILE` | `not-required` | `not-required \| advisory \| required`。不正値は `500 INVALID_CONFIG`（`advisory` へ格下げしない） |
| `CONTENT_ENGINE_ZIP_MODE` | `auto` | `auto \| required \| disabled`。`auto` は URL 設定時のみ Rust 使用、`required` は未設定/障害時 fail-closed |

---

## 2. 障害時の影響範囲（Blast Radius Isolation / `SEC-10`・`OPS-01`）

1. **継続する操作（無影響）**:
   - 認証・フォルダ一覧 (`GET /api/folders/:id`)・権限定義・コメント・ロック・監査照会・通常メタデータ操作は Content Engine に依存せず継続する。
   - `CONTENT_ENGINE_DLP_PROFILE=not-required` 経路の配送および `CONTENT_ENGINE_ZIP_MODE=disabled` の ZIP 生成も継続する。
2. **停止・ブロックされる操作（Fail-Closed）**:
   - `CONTENT_ENGINE_DLP_PROFILE=required` 時のファイル配送（`GET /api/files/:id/content-url`, `/api/files/:id/versions/:versionId/content-url`, `/api/admin/content/files/:id/inspect`, `/api/s/:token/url`, `POST /api/files/:id/wopi-session`, `GET /wopi/files/:fileId(/contents)`）: **URL/セッション未発行・0 bytes で拒否**（`503`/`504`/`502`/`500`/`422`/`413`/`409`）、`audit_logs` に `file.content_delivery_blocked` を記録。
   - **ETag 束縛と `STORAGE_MODE=s3_presigned` 時の配送特性**: `required` 時は検査対象 R2 オブジェクトの ETag に束縛して配信する。`s3_presigned` 構成では S3 署名付き `GET` が非単発であるため、ダウンロード URL も単発 Worker 経由ストリーム（`issueSingleUsePreviewUrl`）へ切り替わる（1 回限りの消費・レジューム不可・Worker 帯域経由となる点に留意）。
   - `CONTENT_ENGINE_DLP_PROFILE=required` 時の非同期分類コンシューマ（`file-classify.ts`）: DLP 評価失敗時は分類を確定せず `'retry'` を返却（`advisory` へ格下げしない）。
   - `CONTENT_ENGINE_ZIP_MODE=required`（または `auto` + URL 設定時）の ZIP ダウンロード（`POST /api/workspace/download-zip`, `GET /api/s/:token/zip`）: 0 ZIP bytes でエラー返却（共有リンクの `download_count` は消費しない）。
3. **劣化継続する操作（Advisory）**:
   - `CONTENT_ENGINE_DLP_PROFILE=advisory`: Content Engine 停止/タイムアウト時は `dlpDegraded: true` / `dlpErrorCode` を監査ログへ記録したうえで配送・分類を継続する。テキストが Rust DLP 上限（4 MiB UTF-8）を超える場合も先頭 4 MiB を走査し、`dlpErrorCode: LIMIT_EXCEEDED` を記録する。
   - バックグラウンドの FTS 用テキスト抽出（`excerpt-extractor.ts`）: 失敗時は `null` として業務操作を止めない。

---

## 3. 監視・トリアージと復旧手順

1. **疎通確認**:
   ```bash
   curl -sf http://127.0.0.1:8790/health | jq .
   ```
   `status == "ok"` および `capabilities: { zip: true, extract: true, dlp: true }` を確認する。
2. **障害原因の切り分け**:
   - Control Plane 側監査ログの `file.content_delivery_blocked` / `dlp.inspection_failed` / `workspace.download_zip` (`status: blocked`) の `errorCode` を確認する:
     - `UNAUTHORIZED` (`502`): `CONTENT_ENGINE_INTERNAL_TOKEN` の不一致または制御文字混入。トークンをローテーション同期する。
     - `CIRCUIT_OPEN` / `UNAVAILABLE` (`503`): `files-content-engine` プロセス停止・起動中・過負荷。プロセス状態とリソースを確認・再起動する。再起動後 `CONTENT_ENGINE_CIRCUIT_RESET_MS` 経過で単一 `half_open` プローブ成功により自動復旧する。
     - `TIMEOUT` (`504`): 巨大 PDF/OOXML またはタイムアウト値不足。Content Engine 側の処理時間と `CONTENT_ENGINE_TIMEOUT_MS` を確認する。
     - `CONCURRENCY_LIMIT` (`503`): Control Plane 同時実行上限に到達。バックログ回復後に解消する。
     - `INVALID_RESPONSE` (`502`): 契約不整合またはプロファイル不正応答・SHA-256 不一致。双方のバージョン（`v1`）を確認する。
3. **緊急ロールバック（PO 承認を伴う運用判断）**:
   - `required` ポリシーの解除（`advisory` や `not-required` への変更）はデータ保護水準を引き下げるため **PO 承認なしに自動切替しない**。
   - 緊急時は `files-content-engine` プロセスの復旧・スケールを優先し、検証済みの E2E スクリプト（`pnpm rust:adapter:e2e`）で疎通と SHA-256・DLP 応答を再確認する。
