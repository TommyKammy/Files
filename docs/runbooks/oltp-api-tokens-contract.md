# Enterprise OLTP Scoped API Tokens Contract & Migration Runbook (Issue #1)

本ドキュメントは `apps/api-oltp`（Migration `0016_api_tokens` 導入、確認版 `af9112b50a5acb052359059ff2947455008ede01` 時点 PostgreSQL 18 + FORCE RLS 47 テーブル + AccessKit `v0.1.0`）における **フォルダー・操作別 API トークン** の公開契約・実効権限合成規則・既存レガシートークン移行手順・失効保証範囲を定義する。

---

## 1. 実効権限の合成規則（Default Deny / Fail Closed）

API トークン経由のあらゆるリクエストでは、次の **5 要素すべての積集合（AND 合成）** で実効権限を算出する。

```text
実効権限 = テナント境界
         ∩ 発行主体（user）の現在ステータス（active・guest 不可）
         ∩ 対象フォルダー/ファイルの現在 ACL（Closure Table + 非全順序 8 ロール）
         ∩ トークン許可操作集合（scopes、空集合不可）
         ∩ トークン許可フォルダー集合（folder_ids + include_subfolders、空集合不可）
```

- 未指定や空集合を「全件許可」と解釈しない（DB CHECK 制約および認証時 fail-closed 拒否の二重強制）。
- 発行者が後日 `owner` や `sys_admin` へ昇格しても、既発行トークンが保持する `scopes` / `folder_ids` の上限を超えない。
- 名前や可変パスではなく、不変の **同一テナント内フォルダー ID** に束縛する。フォルダーが範囲外へ移動された場合や祖先が削除された場合は即座に非表示（一覧/検索件数にも非算入、`404`）となる。
- `api_token` の管理操作（発行・一覧・詳細・ローテーション・失効）自体は **Cookie/OIDC セッション限定** であり、API トークンによる自己管理は拒否される。管理リソース DTO は AccessKit `v0.1.0`（`hardProhibitedFields: ['tokenHash']` + `mandatoryDenies` for `guest` + `validateWrite`）で保護される。

---

## 2. 正規スコープ（7 種）とルート・Capability 対応表

ワイルドカードや暗黙の権限包含は持たない。API トークン認証・許可リスト判定の対象において、下表および注記に存在しないルートはすべて **`403 TOKEN_OPERATION_NOT_ALLOWED`** で拒否される。

確認版: `af9112b50a5acb052359059ff2947455008ede01`（`apps/api-oltp/src/domain/api-tokens.ts` の `API_TOKEN_ROUTE_SCOPE_MATRIX` 全 31 ルート = `/api/*` 16 ルート + `/v1/oltp/*` 15 ルートと一致）

| スコープ | 発行時に必要なフォルダー capability | 実行時に許可される最小 capability | 許可ルート |
|---|---|---|---|
| `folders:read` | `folder.list` | `folder.list`, `folder.traverse` | `GET /v1/oltp/folders`, `GET /api/folders/roots`, `GET /api/folders/:folderId/children`, `GET /api/folders/:folderId/breadcrumbs` |
| `files:metadata:read` | `item.preview` | `item.preview` | `GET /api/files/:fileId`, `GET /v1/oltp/files/:fileId/governance`, `GET /v1/oltp/files/:fileId/classification-status`, `GET /api/files/:fileId/classification-status` |
| `files:versions:read` | `item.preview` | `item.preview` | `GET /v1/oltp/files/:fileId/versions`, `GET /v1/oltp/files/:fileId/versions/:versionId`, `GET /api/files/:fileId/versions` |
| `files:content:read` | `item.download` | `item.download`, `item.preview` | `POST /v1/oltp/files/:fileId/delivery-ticket`, `GET /api/files/:fileId/content-url`, `GET /api/files/:fileId/content`, `GET /api/files/:fileId/versions/:versionId/content-url`, `GET /api/files/:fileId/versions/:versionId/content`, `GET /v1/oltp/sync/files/:fileId/chunks` |
| `files:create` | `item.upload_new` | `item.upload_new` | `POST /api/files/upload-init`（新規作成/`rename`）, `PUT /api/files/upload-put/:sessionId`, `POST /api/files/upload-complete`, `GET /api/upload-operations/:operationId`, `GET /v1/oltp/upload-operations/:operationId`, `POST /v1/oltp/sync/uploads/init`（新規）, `PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex`, `POST /v1/oltp/sync/uploads/:sessionId/commit`（新規） |
| `files:version:create` | `item.upload_version` | `item.upload_version` | 上記アップロード経路のうち既存ファイルへの新版追加（`conflictPolicy: 'new_version'` / `expectedFileId`・`expectedVersion`）および `GET /api/upload-operations/:operationId`, `GET /v1/oltp/upload-operations/:operationId` |
| `search:read` | `folder.list` | `folder.list`, `item.preview` | `GET /v1/oltp/files/search`, `GET /api/search` |

※ 任意有効トークンで許可する自己照会・契約検証ルート: `GET /v1/oltp/auth/me`, `GET /api/auth/me`, `POST /v1/oltp/authz/check`。
※ API トークン専用の MCP 最終再検証・監査ルート: `POST /v1/oltp/mcp/audit-and-verify`（Web セッション等の非トークン主体は `403`。入口判定では `files:versions:read` または `search:read` を要求し、最終検証ではツール別に `get_file_version`・`list_file_versions` は `files:versions:read`、`find_files` は `search:read` を必須とし、さらにホスト側合成テナント許可リストを強制。詳細: [oltp-readonly-mcp-contract.md](oltp-readonly-mcp-contract.md)）。

### 初期非対象操作（有効な API トークンの許可リスト判定では原則 `403`、未実装操作は利用不可）
- 共有リンク作成/管理（`apps/api-oltp` 未実装のため利用不可）・共有一覧（`GET /api/shared-items` [固定空配列スタブ] 等）
- 削除・完全削除・復元（`DELETE /api/files/:fileId`, `DELETE /v1/oltp/files/:fileId/purge`, `DELETE /api/folders/:folderId` 等）
- ACL 権限変更（`/api/permissions*`）
- フォルダー作成・移動・リネーム・ファイルリネーム・分類変更（`POST/PATCH /api/folders*`, `PATCH /api/files/:fileId`, `PATCH /v1/oltp/files/:fileId/classification`）
- 管理・ガバナンス・監査閲覧・Notes・Timeline・API トークン自己管理（`/v1/oltp/admin/*`, `/v1/oltp/governance/*`, `/v1/oltp/audit/*`, `/api/notes*`, `/v1/oltp/notes*`, `/api/items/*/timeline*`, `/api/api-tokens*`, `/v1/oltp/api-tokens*`）

---

## 3. 既存レガシー Edge トークンの扱い・移行・段階切替手順

レガシー Edge（`apps/api`）のトークンは `files:read` / `files:write` / `folders:write` の粗粒度スコープのみを持ち、フォルダー制約を持たなかった。**`apps/api-oltp` では暗黙の自動変換・自動拡大を行わず、レガシースコープ指定の発行要求を `400 LEGACY_SCOPE_NOT_ALLOWED` で明示拒否する。**

| レガシースコープ | 移行時の推奨正規スコープ | 備考 |
|---|---|---|
| `files:read` | `files:metadata:read`, `files:versions:read` | 本文ダウンロードが必要な連携のみ `files:content:read` を明示追加 |
| `files:write` | `files:create` または `files:version:create` | 新規作成のみ／新版追加のみを原則分離 |
| `folders:write` | （割り当て不可） | 初期機械連携の対象外 |

### 移行・段階切替チェックリスト
1. **棚卸し**: 既存利用中の連携ジョブごとに「利用フォルダー ID」「配下の要否」「必要最小操作（読取メタ/版/本文/新規/新版）」を特定する。
2. **新トークン発行（最小権限）**: 有効期限（`1..365` 日）・用途（`purpose`）・対象 `folderIds`（`1..100` 件）・`scopes` を指定して `POST /api/api-tokens`（または `/v1/oltp/api-tokens`）で新規発行する。
3. **ステージング検証**: `POST /v1/oltp/authz/check` および合成フォルダー A/B テストで許可・拒否が期待どおりであることを確認する。
4. **切替・旧資格情報失効**: クライアント設定を切り替えた後、旧トークンを `DELETE /api/api-tokens/:tokenId` で即時失効する（ローテーション時は `POST /api/api-tokens/:tokenId/rotate` により旧トークン失効と新トークン発行を単一トランザクションで実行する）。
5. **障害・ロールバック原則**: 切替失敗や機能停止時であっても、スコープの緩和・空スコープ全件化・レガシートークンへの自動フォールバックは絶対に行わない。

---

## 4. 既発行 URL / Delivery Ticket の有効期間と即時失効範囲

- **即時失効が効く操作**（失効 API 実行直後から `revoked_at` + `users.permission_epoch` 更新により即時遮断）:
  - 全 HTTP API リクエスト（`401 TOKEN_EXPIRED_OR_REVOKED`）
  - 進行中アップロードのチャンク PUT / コミット確定（ハンドラー内での拒否時はセッションを `aborted` 化し、ステージ済みチャンクを即時回収。ハンドラー前のミドルウェア `401 TOKEN_EXPIRED_OR_REVOKED` 応答時はセッション TTL 満了クリーンアップで回収）
  - ローテーション（`POST /api/api-tokens/:tokenId/rotate`）は **所有者本人のみ** 許可し、失効済み・期限切れトークンのローテーションを `409` で拒否する（管理者は一覧・詳細・失効のみ可能）
  - 新規 `content-url` / `delivery-ticket` 発行
  - **Data Plane Gateway の `POST /v1/oltp/internal/delivery/reauthorize`**（チケットに `apiTokenId` を署名内包含し、Gateway が Control Plane の内部再認可 API を呼び出す。認可世代不一致時は `409 AUTHZ_EPOCH_STALE`、ライブトークン検証失敗時は `403 TOKEN_REVOKED_OR_OUT_OF_SCOPE` で配送を拒否する）
- **既発行 Delivery Ticket の TTL**: 既定 `60 秒` / 最大 `300 秒`（`DATA_PLANE_TICKET_SECRET` HMAC 署名）。ただし上記のとおり配信開始前にライブ再認可を通るため、失効後は新規・既存チケットともに配信されない。
- **既にクライアントへ配信開始・完了済みのバイト列**: 技術上回収不可。機密区分・ダウンロード権限は最小限の `files:content:read` 付与で制限する。

---

## 5. 監査イベント・非露出保証

- 記録イベント:
  - `api_token.created` / `api_token.rotated` / `api_token.revoked` → `audit_logs` + `outbox_events`（Retraced）
  - `api_token.access.denied` → `audit_logs` のみ（403 storm による outbox 容量枯渇 / 書き込み停止を防ぐための意図的設計）
- 記録項目: `tokenId`, `tokenPrefix`, `actorId`, `routeTemplate`, `requiredScope`, `reasonCode`, `correlationId`
- **非露出保証**: 平文トークン（`fls_...`）、`token_hash`、署名付き URL、Delivery Ticket 原文は監査ログ・テレメトリー・一覧/詳細応答のいずれにも一切記録・返却しない（作成・ローテーション直後の 1 回応答でのみ平文トークンを返却）。
