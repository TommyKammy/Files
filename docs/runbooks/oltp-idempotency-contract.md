# Enterprise OLTP 冪等性契約 Runbook（`C-07b` / Issue #63）

`apps/api-oltp` の全 102 更新系（`POST`/`PUT`/`PATCH`/`DELETE`）ルートに対する冪等性契約と実装規約の正本。コード側の機械検証台帳は [idempotency-contracts.ts](../../apps/api-oltp/src/security/idempotency-contracts.ts)（`ROUTE_CONCURRENCY_CONTRACTS` と 1:1 整合を単体テストで強制）。

## 1. 共通原則

1. **グローバルロック順序**: `Idempotency-Key` を伴うトランザクションでは、`lockIdempotencyKey(tx, tenantId, idempotencyKey)`（`oltp_idempotency` アドバイザリロック）を必ず最初に取得してから、`oltp_folder_hierarchy` / `users` / `tenants` / `folders` / `files` / `note_documents` / `permissions` / `file_share_grants` / `api_tokens` / `sync_changes` のロックへ進む。
2. **認可先行・存在秘匿**: 構文・業務入力検証および認可失敗（`403`）・対象不存在／非可視判定を、`400 IDEMPOTENCY_KEY_REQUIRED` や `409 IDEMPOTENCY_CONFLICT` より先に評価する。共有・API トークン等の対象非可視は oracle-free `404`、Notes 添付（`POST /api/notes/:fileId/attachments`・`POST /v1/oltp/notes/:fileId/attachments`）は既存 Notes 認可契約どおり `accessMode !== 'full'` を `403` + `note.attachment_upload.denied` 監査、不存在・論理削除済みを `404 NOTE_NOT_FOUND` で返す。Legal Hold / Retention は同一主体・同一操作・同一 payload の完全一致リプレイに限り、対象削除後のリプレイ契約（`currentState: 'deleted'`）を維持する。
3. **ライブ再投影**: `operation_idempotency.result_json` には作成・対象識別子のみを保存し、リプレイ時は現在の DB 状態を再読込して `Idempotency-Replayed: true` ヘッダを付与する。作成／更新／トークン発行系はボディにも `replayed: true`・`currentState` を含めて HTTP `200`（ただし `POST /api/permissions` の新規付与生存リプレイは HTTP `201`）を返し、取消系（`DELETE /api/permissions/:permissionId`・`POST /api/share-grants/:grantId/revoke`・`POST /v1/oltp/governance/share-grants/:grantId/revoke`）はヘッダ通知のみで既存レスポンス形（`{ ok: true, id }` / `{ shareGrant }`）を維持する。
4. **秘密鍵の非保存（トークン発行 4 ルート）**: `api_token` / `scim_token` の発行ルートでは、平文トークン（`fls_...` / `scim_...`）および `token_hash` を `operation_idempotency` に一切保存しない。また `operation_idempotency.operation_id` と `audit_logs` / `outbox_events` の `operation_id` を同一値で記録する。リプレイ時は `200`・`Idempotency-Replayed: true`・`token: null`・`replayed: true` を返し、`currentState` は API トークンが投影済み `apiToken.status` に一致する `'active' | 'revoked' | 'expired' | 'deleted'`、SCIM トークンが `'active' | 'revoked' | 'deleted'` となる。
5. **キー形式**: `IDEMPOTENCY_KEY_RE` = `/^[\x21-\x7e]{1,128}$/`（空白を含まない印字可能 ASCII 1〜128 文字）。`idempotency_key_required` の JSON ルートでヘッダと body の両方を指定して不一致の場合は `400 INVALID_REQUEST`。なお既存の `POST /api/governance/events`・`POST /v1/oltp/governance/events`（`domain_key_required`）はヘッダまたは `body.idempotencyKey` を受け付け、両方指定時はヘッダを優先する（不一致でも `400` にはしない）。

## 2. `Idempotency-Key` 必須ルート一覧（全 13 ルート）

| PR | ルート | 受付箇所 | `action` | 初回 | リプレイ（`Idempotency-Replayed: true`） |
|---|---|---|---|---|---|
| PR 1/2 | `POST /api/permissions` | Header / Body | `permission.grant_or_update` | `201` / `200` | 生存新規付与は `201`、更新・削除済みは `200`、`currentState: 'active' \| 'deleted'` |
| PR 1/2 | `PATCH /api/permissions/:permissionId` | Header / Body | `permission.update` | `200` | `200`, `replayed: true`, `currentState: 'active' \| 'deleted'` |
| PR 1/2 | `DELETE /api/permissions/:permissionId` | Header / Body | `permission.revoke` | `200` | `200` ヘッダ通知のみ（`{ ok: true, id }`、生存行共存は `409` fail-closed） |
| PR 1/2 | `POST /api/share-grants/:grantId/revoke` | Header | `share_grant.revoke` | `200` | `200` ヘッダ通知のみ（`{ shareGrant }`、live `revokedAt` 優先） |
| PR 1/2 | `POST /v1/oltp/governance/share-grants/:grantId/revoke` | Header | `share_grant.revoke` | `200` | `200` ヘッダ通知のみ（`{ shareGrant }`、live `revokedAt` 優先） |
| PR 2/2 | `POST /v1/oltp/governance/legal-holds` | Header / Body | `legal_hold.create` | `201` | `200`, `currentState: 'active' \| 'released' \| 'deleted'` |
| PR 2/2 | `POST /v1/oltp/governance/retention-policies` | Header / Body | `retention_policy.create` | `201` | `200`, `currentState: 'active' \| 'deleted'` |
| PR 2/2 | `POST /api/notes/:fileId/attachments` | Header | `note.attachment.upload` | `201` | `200`, object-store `putObject` スキップ |
| PR 2/2 | `POST /v1/oltp/notes/:fileId/attachments` | Header | `note.attachment.upload` | `201` | `200`, object-store `putObject` スキップ |
| PR 2/2 | `POST /api/api-tokens` | Header / Body | `api_token.create` | `201` | `200`, `token: null`, `currentState: 'active' \| 'revoked' \| 'expired' \| 'deleted'` |
| PR 2/2 | `POST /v1/oltp/api-tokens` | Header / Body | `api_token.create` | `201` | `200`, `token: null`, `currentState: 'active' \| 'revoked' \| 'expired' \| 'deleted'` |
| PR 2/2 | `POST /api/admin/scim-tokens` | Header / Body | `scim_token.create` | `201` | `200`, `token: null`, `currentState: 'active' \| 'revoked' \| 'deleted'` |
| PR 2/2 | `POST /v1/oltp/admin/scim-tokens` | Header / Body | `scim_token.create` | `201` | `200`, `token: null`, `currentState: 'active' \| 'revoked' \| 'deleted'` |

## 3. 全 102 ルート分類サマリー

| カテゴリ | 意味 |
|---|---|
| `idempotency_key_required` (13) | `Idempotency-Key` 必須・`operation_idempotency` 永続化・ライブ再投影 |
| `domain_key_required` (6) | `submissionId`（`timeline_submissions`）、ヘッダまたは `body.idempotencyKey`（`governance_operations`、両方指定時はヘッダ優先）、または必須 `body.operationId`（`POST /api/trash/bulk-purge`・`POST /v1/oltp/trash/bulk-purge` の `purge_jobs`） |
| `idempotency_key_optional_or_unique` (8) | 任意冪等キー（`operation_idempotency` / `POST /api/files/upload-init` の `body.operationId` / `purge_jobs`）または DB 一意制約（`ai_classification_jobs` 等） |
| `cas_version_guarded` (33) | `expectedVersion` / `expectedCurrentVersionId` / `expectedTargetVersion` の楽観的並行制御で二重更新を `409` 防止（`POST /v1/oltp/sync/uploads/init` はクライアント冪等キー非対応の短命ステージングセッション作成で、重複版防止は `commit` 側で強制） |
| `state_transition_or_unique_guarded` (26) | `FOR UPDATE` 状態遷移または不変複合 PK（`governance_rule_definitions` / `governance_workflow_definitions`）で状態未変化中の直後の重複実行を防止（別操作を挟んだ遅延再送、例: `cancel-queued-jobs` 後の新規ジョブ投入や `trash/restore` 後の再削除には非対応。永続キーや削除世代束縛は将来課題） |
| `read_only_or_stateless_or_reconcile` (16) | 読取専用プレビュー／検証、短命チケット発行、再集計・GC 収束、または無変更スタブ |

## 4. 検証・運用メモ

- **単体整合テスト**: `apps/api-oltp/tests/unit/idempotency.test.ts` が `ROUTE_IDEMPOTENCY_CONTRACTS` と `ROUTE_CONCURRENCY_CONTRACTS` の全 102 ルート 1:1 一致、全 19 必須キールート（`idempotency_key_required` 13 + `domain_key_required` 6）の body 許可フィールド（`body.idempotencyKey` / `body.operationId` / `body.submissionId`）と `REQUEST_CONTRACTS` の一致、および `idempotency_key_required` 13 ルートの `(action, acceptedKeySources, replayStatuses, secretSafe)` 期待値表との完全一致を保証する（`REQUEST_CONTRACTS` 自体は action・再送ステータス・受付ヘッダを持たない）。
- **実 PG 回帰テスト**: `apps/api-oltp/tests/pg/share-idempotency.pg.test.ts`（PR 1/2 の 5 ルート）および `apps/api-oltp/tests/pg/idempotency-routes.pg.test.ts`（PR 2/2 の 8 ルート、未確定 `COMMIT` 直列化・照合失敗保持・部分 `putObject` 失敗・Notes 添付を含む全 5 処理のロック待機中失効競合・検証順序・期限切れリプレイ・共有 `operation_id` を含む）。
- **クライアント対応**: `apps/web/src/lib/files-api/{sharing,notes,webhooks-tokens,admin-scim-tokens,legal-holds}.ts` が各必須ルートへ `Idempotency-Key` を付与する。管理 3 UI（`AdminScimTokensSection` / `AdminLegalHoldsSection` / `AdminWebhooksTokensSection`）は共通フック `useIdempotentIntent`（`apps/web/src/lib/use-idempotent-intent.ts`）で入力変更時（`A → B → A` 含む）に即座にキーを破棄し、一時失敗時は同一キーを維持、成功・確定的 4xx・終了／アンマウントで破棄する。`NobitaNoteEditor` は `createConcurrentIdempotentIntentRegistry` + コンテンツダイジェスト署名で並行添付操作を個別に管理し、世代変更・アンマウントで全件破棄する。リプレイ応答（`replayed: true, token: null`）時は秘密鍵を再表示しない案内を表示する。なお `AdminLegalHoldsSection`（`/api/admin/legal-holds`）および `AdminWebhooksTokensSection`（旧 Edge scope / `folderIds` 未指定）の既存 Edge → OLTP BFF 接続移行は本 Issue の範囲外として別 Issue で扱う。
- **障害ロールバック**: `note_attachments` のオブジェクトストア書込・補償削除は `uploadNoteAttachmentWithStore`（`repositories/note-repository.ts`）に集約されている。トランザクションコールバック内での失敗（部分 `putObject` 失敗を含む）は確定ロールバックとして補償削除し、コールバック完了後の例外（PostgreSQL `COMMIT` 成否不明）は別トランザクションで `SET LOCAL lock_timeout = '2000ms'` と同一 `lockIdempotencyKey` を取得してから `note_attachments` 行の実在を照合する。存在確認時・ロックタイムアウト時・照合不能時は削除しない（未確定 `COMMIT` およびデータ消失防止）。`FsNoteAttachmentStore.putObject` は `.meta.json` 書込失敗時に本体ファイルを削除する。また `registerNoteAttachment` は冪等ロック取得後に `users` 行を `FOR SHARE` で再読込し、有効主体であることを確認する。
