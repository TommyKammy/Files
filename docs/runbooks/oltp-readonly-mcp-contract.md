# Enterprise OLTP — Read-Only Metadata MCP Contract (`feat/issue5-readonly-mcp`)

対象: GitHub Issue #5（`apps/api-oltp/src/mcp/*`, 新規 npm/Cargo 依存ゼロ, DB マイグレーション追加なし, `FORCE RLS` 47 テーブル維持）。

## 1. 境界と責務分離

- **DB / S3 直結禁止**: MCP アダプターは PostgreSQL やオブジェクトストレージへ一切直接接続せず、`apps/api-oltp` の認可済み HTTP API のみを `fls_` API トークン（`Authorization: Bearer`）で呼び出す。
- **既定無効 & 障害分離**: 既定値は `OLTP_MCP_ENABLED=false`。MCP を起動しない／停止している場合でも、通常の Web 操作・HTTP アップロード・配信には一切影響しない。
- **合成データ専用ゲート（`P1-05` / `R2-P1-04` / `R3-P1-03` / `C-09d`）**: 本フェーズでは外部 AI 送信ポリシーの本格統合前のため、クライアント側（`OLTP_MCP_SYNTHETIC_ONLY=true`）と **ホスト側許可リスト（`OLTP_MCP_SYNTHETIC_TENANT_IDS`、カンマ区切り、既定空＝全テナント拒否 / default-deny）** の両方を満たさない限り配送を拒否（fail-closed）する。ホストは `GET /v1/oltp/auth/me` で `mcpSyntheticEligible` を返し、アダプターは**リソース照会前**に非承認テナントを同一 `FORBIDDEN` で拒否する（最終 `audit-and-verify` でも再強制）。なお、`C-09d` により **OLTP ホスト側は実効本番モード（`NODE_ENV` 未設定／空文字／`production`、または `OLTP_ALLOW_NON_LOOPBACK=true`）で非空の `OLTP_MCP_SYNTHETIC_TENANT_IDS` の起動を拒否する**ため、合成データ向け MCP 配送は現時点では `NODE_ENV=development` または `test`（かつ `OLTP_ALLOW_NON_LOOPBACK` 無効）の隔離ホストでのみ利用可能。
- **通信保護（`P2-08`）**: `OLTP_MCP_BASE_URL` は非 loopback ホストでは `https://` 必須。`http://` は `127.0.0.1` / `::1` / `[::1]` / `localhost` の合成検証環境のみ許可し、URL 内の資格情報・クエリ・フラグメントを拒否する。
- **最小構成スイッチ**:
  - `OLTP_MCP_ENABLED=true` + `OLTP_MCP_SYNTHETIC_ONLY=true`: **`get_file_version`**（指定版メタデータ照会）のみ公開。
  - `OLTP_MCP_DISCOVERY_ENABLED=true`: **`list_file_versions`** および **`find_files`** を明示的に追加公開。
  - `OLTP_MCP_ALLOW_DISPLAY_NAME=true`: ファイル表示名（外部由来データ、`untrustedExternalData: true` として構造化返却）を出力へ含める（既定は非返却）。

## 2. プロトコルライフサイクルとツール契約

- **MCP バージョンネゴシエーション**: `2025-06-18`（既定）、`2025-03-26`、`2024-11-05` をサポート。
- **ハンドシェイク必須**: `initialize` → `notifications/initialized`（`id` なしの通知には応答しない）完了前の `tools/list` / `tools/call` は `-32002 Server not initialized` で拒否する。再 `initialize` は `-32600` で拒否。JSON-RPC `id` は空でない 128B 以下の文字列または安全整数のみ許可し、`null`/小数は拒否する。`stdio` 受信フレームは 64 KiB 上限で境界管理し、EOF 時は未処理の応答をドレインしてから終了する。
- **入力・出力スキーマ厳格化**: 全 3 ツールに `inputSchema`（`additionalProperties: false`）と `outputSchema`（`additionalProperties: false`）の両方を公開し、ランタイムでも未知引数・`. / ..` ID・暦日不正や UTC 年 `0001..9999` 外（`0000-01-01T00:00:00Z` / `0001-01-01T00:00:00+09:00` / `2026-02-30` / `24:00:00` / >3 桁小数秒）の RFC 3339 日時・数値範囲違反・`sha256Status`/`verifiedSha256` 不整合・未知 `retention.status`・深さ超過（>8）や禁止キー付きエンベロープを拒否する。
- **認証付き不透明カーソル（`P1-01` / `P2-02` / `R2-P2-06` / `R3-P3-01`）**: `find_files` は常に `sortBy=updated_at&sortDir=desc&includeTotalCount=false` で照会し、カーソル内にファイル名を一切含めない。検索・版一覧カーソルは `OLTP_CURSOR_SIGNING_SECRET`（全環境で 32 文字以上を採用、未満は一時鍵＋警告／本番は起動拒否）の HMAC-SHA256 署名と `(tenantId, userId, apiTokenId, scope/fileId, authzEpoch)` へ束縛され、改ざん・別主体・別トークン・範囲変更・失効後の再利用を拒否する。
  - **運用要件**: 本番または非 loopback 起動（`NODE_ENV=production` / `OLTP_ALLOW_NON_LOOPBACK=true`）では `OLTP_CURSOR_SIGNING_SECRET`（32 文字以上）を必須とし、未設定時は起動拒否する。マルチインスタンス間・ローリング更新中は同一鍵を共有すること（既存未署名カーソルは無効化され先頭ページから再取得となる）。

| ツール名 | 必須引数 | 任意引数（上限） | 返却項目（AccessKit `v0.1.0` + 全体出力検証） |
| :--- | :--- | :--- | :--- |
| `get_file_version` | `fileId`, `versionId` | — | `untrustedExternalData: true`, `version`（`fileId`, `versionId`, `versionNum`, `sizeBytes`, `createdAt`, `isCurrent`, `mimeType`, `classification`, `sha256Status`, `verifiedSha256`, `retentionStatus`, `retainUntil`, `retentionPolicySource`, `evaluatedAt`, 許可時のみ `displayName`） |
| `list_file_versions` | `fileId` | `limit` (既定 10 / 上限 50), `cursor` | `fileId`, `currentVersion`, `currentVersionId`, `evaluatedAt`, `versions[]`, `nextCursor` |
| `find_files` | `folderAlias`（サーバー設定済み論理別名のみ） | `nameQuery` (<= 128), `updatedFrom`, `updatedTo`, `limit` (既定 10 / 上限 50), `cursor` | `untrustedExternalData: true`, `folderAlias`, `files[]`（`fileId`, 許可時のみ `displayName`, `updatedAt`, `currentVersionId`）, `nextCursor` |

- 版 ID が一致しない場合、HTTP `GET /v1/oltp/files/:fileId/versions/:versionId` および MCP `get_file_version` は最新版へ補完せず `404 VERSION_NOT_FOUND` / `NOT_FOUND` を返す。

## 3. 最終鮮度再検証・永続監査（fail-closed）・AccessKit `v0.1.0`

- **最終鮮度再検証 & 永続監査（`P1-02` / `P1-04` / `R2-P1-02` / `R2-P1-03` / `R2-P2-07`）**:
  - 取得経路（`get_file_version` / `list_file_versions` / `/v1/oltp/files/search`）は `REPEATABLE READ` 単一スナップショットで実行し、全空結果パスを含めて実 `accessEpoch` を返却（`pg_trgm` 候補 0 件時も同様）。
  - 3 ツールすべてがスキーマ検証・再帰的禁止キー検査（深さ >8 は fail-closed）・秘密値検査（短い `Basic` 認証情報・クォート直後 `Bearer` 含む）・外枠 JSON-RPC エンベロープ全体バイト上限チェック（成功/エラーとも `maxOutputBytes`、`tools/list` は 16 KiB 上限）通過後に `POST /v1/oltp/mcp/audit-and-verify` を呼び出す。
  - **統一ロック順（デッドロック回避 `R3-P1-02` / `R4-P1-01`）**: `verifyAndAuditMcpDelivery` は **`lockTenantFolderHierarchyShared` → `users FOR SHARE` → `tenants FOR SHARE` → `api_tokens FOR SHARE` → `folders/files/file_objects FOR SHARE`（ID 昇順）** を保持し、トークン失効/ローテート側は `users FOR NO KEY UPDATE` → `api_tokens FOR UPDATE`、分類変更・インプレイス隔離・Web upload init/complete 側は排他 `lockTenantFolderHierarchy` を先取得する。最終 `accessEpoch` 再読込**後**に `expires_at > now` を検査し、`SAVEPOINT mcp_allowed_audit` 内で `audit_logs` + `outbox_events` を書き込んだ直後にも期限を再確認（超過時は `ROLLBACK TO SAVEPOINT` のうえ `TOKEN_EXPIRED_BEFORE_COMMIT` で拒否記録）する（`R4-P1-02`）。DB `COMMIT` 後の HTTP→`stdio` 転送ウィンドウ自体はトランザクション外としてクライアント側 `stderr` ログで突合する。
  - **現在版結合（`R3-P2-05`）**: `get_file_version` / `list_file_versions` は `expectedCurrentVersionId`（+ `list_file_versions` は全 `deliveredVersionIds`）、`find_files` は全 `(deliveredFileIds, deliveredFileCurrentVersionIds)` ペアを最終検証で結合する。
  - **監査の意味論境界**: ホストの `mcp.metadata_read` 監査は「ロック下での最終認可通過・返却承認」を保証する。監査コミット完了後に発生する HTTP→`stdio` 転送切断や外部クライアント側の受信成否までは DB トランザクションで包含できないため、別途クライアント側 `stderr` ログ（相関 ID 付き）で突合する。
  - **存在/スコープ秘匿 & 未検証ターゲット保護（`R2-P1-05` / `R3-P2-03`）**: `audit-and-verify` は ID 形式検証（`fls_` 等拒否）とリソース依存照会前のツール別必須スコープ検証を実施し、未検証拒否時の `target_id` は固定 `'mcp:unverified'` とする。不存在・削除済み・スコープ外・ACL 不可視を外部応答上は同一 `(404 RESOURCE_NOT_FOUND, "Resource not found or inaccessible")`（`find_files` 非空検証失敗時は同一 `409 STALE_CONTEXT`）へ統一し、詳細な `reasonCode` は保護された監査メタデータのみに記録する。
  - `audit_outbox` 容量超過時は `503 AUDIT_CAPACITY_HALT` で配送を停止（fail-closed）する。
  - `X-Oltp-Expected-Actor-Id` 不一致（403）および MCP 必須ルートに対するミドルウェアのスコープ/操作拒否（`R3-P2-04`）時は `recordApiTokenAccessDeniedStrict` で `api_token.access.denied` を `audit_logs` + `outbox_events`（`sink: 'retraced'`）へ原子記録し、永続化失敗時は握りつぶさず `503 AUDIT_PERSISTENCE_UNAVAILABLE` を返す。
- **AccessKit `v0.1.0`（catalog/policy `revision: 2`）**:
  - `@accesskit/protector-json` + `@accesskit/enforcement`（`enforceRead` / `listPresenterOf`）に加え、上流全 5 DTO の再帰的禁止キー検査・エンベロープ全体に対する `validateToolOutput`・JSON-RPC 外枠込みサイズ上限（`jsonrpc` + `id` + `content` + `structuredContent` <= `maxOutputBytes`）・各文字列葉に対する `fls_` / `X-Amz-*` / `Bearer` / `Basic` / JWT 検知を適用する。

## 4. エラー分類と再試行ポリシー

| `error.category` | HTTP 元コード / 条件 | `retryable` | 再試行方針 |
| :--- | :--- | :---: | :--- |
| `NOT_FOUND` | `404`（ファイル/版不在、トークン範囲外） | `false` | 再試行しない（最新版補完しない） |
| `FORBIDDEN` | `401` / `403`（失効、権限不足、`expectedActorId` 不一致、`syntheticOnly` 違反） | `false` | 再試行しない |
| `INVALID_PARAMS` | `400` / 未知キー / 未知 `folderAlias` / `. / ..` ID / 非 RFC 3339 日時 | `false` | 再試行しない（未知キー・ツール名はエコーしない） |
| `STALE_CURSOR` | `409 STALE_CURSOR`（認可世代変化・別主体/別トークン/別範囲カーソル再利用） | `false` | 先頭ページから再取得 |
| `STALE_CONTEXT` | `409 STALE_CONTEXT`（配送前の移動・権限変更・世代更新） | `false` | 再取得してやり直す |
| `RATE_LIMITED` | `429` またはローカル分間制限 | `false`（アダプター内） | **アダプター内で即時再試行しない**。`retryAfterSeconds` を参照し呼び出し元でバックオフ |
| `TRANSIENT_UNAVAILABLE` | `5xx` / タイムアウト / ネットワーク断 / 不正上流 DTO / `503 AUDIT_CAPACITY_HALT` | `true`（5xx GET のみ） | GET に限り全体期限（`OLTP_MCP_TIMEOUT_MS`）内で最大 `OLTP_MCP_MAX_RETRIES`（上限 `2`）回再試行。**「該当なし」として扱わない** |
| `OUTPUT_POLICY_BLOCKED` | ワイヤー出力上限超過・禁止キー・秘密値検知 | `false` | 再試行しない |
| `MCP_DISABLED` | `OLTP_MCP_ENABLED !== 'true'` | `false` | 設定を確認 |

## 5. 合成データ用最小構成例（`stdio`）

```json
{
  "mcpServers": {
    "files-readonly": {
      "command": "node",
      "args": ["apps/api-oltp/dist/mcp/stdio-server.js"],
      "env": {
        "NODE_ENV": "test",
        "OLTP_MCP_ENABLED": "true",
        "OLTP_MCP_SYNTHETIC_ONLY": "true",
        "OLTP_MCP_DISCOVERY_ENABLED": "false",
        "OLTP_MCP_ALLOW_DISPLAY_NAME": "false",
        "OLTP_MCP_BASE_URL": "http://127.0.0.1:4100",
        "OLTP_MCP_API_TOKEN": "fls_replace_with_synthetic_readonly_token",
        "OLTP_MCP_EXPECTED_ACTOR_ID": "u-synthetic-reader",
        "OLTP_MCP_FOLDER_ALIASES": "{\"reports\":{\"folderId\":\"fld-reports\",\"includeSubfolders\":true}}",
        "OLTP_MCP_TIMEOUT_MS": "5000",
        "OLTP_MCP_MAX_RETRIES": "2",
        "OLTP_MCP_RATE_LIMIT_PER_MIN": "60"
      }
    }
  }
}
```

- 上記は結合試験・合成データ検証用の例であるため `NODE_ENV=test` を明示している。**クライアント側（`mcp:stdio`）**は `NODE_ENV` 未設定／空文字／`production` の場合に本番扱いとなり、`OLTP_MCP_BASE_URL` の `https://` および `OLTP_MCP_API_TOKEN` の強度・非見本検証が必須となる（`C-09d`）。**ホスト側（`api-oltp`）**は実効本番モードで `OLTP_MCP_SYNTHETIC_TENANT_IDS` の設定自体を拒否するため、合成 MCP 配送には非本番ホスト（`NODE_ENV=development` / `test` かつ `OLTP_ALLOW_NON_LOOPBACK` 無効）が必要。

- トークンには最小スコープ（最小構成なら `files:versions:read` のみ、探索有効化時は `files:versions:read` + `search:read`）を付与する。
- `stderr` 構造化ログおよび DB `audit_logs` には `{ toolName, principalSummary/apiTokenId, correlationId, outcome, resultCount, durationMs, errorCategory/reasonCode }` のみ記録し、検索語・ファイル名・署名 URL・API トークンは記録しない。
