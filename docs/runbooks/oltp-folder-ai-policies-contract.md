# Runbook: フォルダー単位の機密区分必須化・AI 分類送信先制御契約（Migration `0018_folder_ai_policies`）

GitHub Issue #3 の `apps/api-oltp` 契約・移行影響確認・滞留ジョブ安全停止手順を定義する（ADR-0001 / `AI-01`〜`AI-03` / `SEC-01` / `OBS-01`）。

## 1. 後方互換（デフォルト値）

- `folder_ai_policies` 行が存在しない既存フォルダーは以下として扱う（既定値を一括変更しない）：
  - `classificationRequirement`: `optional`
  - `unsetFallbackAction`: `manual_review`（アップロードを拒否しない）
  - `aiMode`: `inherit`（テナント上限に従う）
  - `allowedRouteIds`: `null`（データスコープ・テナント方針が許可する登録済みルート全体）
  - `autoEnqueueOnUpload`: `false`（自動分類キュー投入なし）

## 2. 3 つの設定例と挙動

| 設定例 | `classificationRequirement` | `unsetFallbackAction` | `aiMode` | `allowedRouteIds` | 期待挙動 |
|---|---|---|---|---|---|
| **明示分類必須・AI 無効** | `explicit_required` | `reject` | `disabled` | `[]` or `null` | 申告なし（`null` / `unset`）は転送開始前に `422 CLASSIFICATION_REQUIRED`（セッション・チャンク・推論 0 件）。明示申告済みの保存は成功し、キュー投入・推論 0 件。 |
| **継承可・AI 無効** | `inherit_or_explicit` | `reject` or `manual_review` | `disabled` | `null` | 親フォルダー分類または既存版の分類があれば継承採用。未決定時は `reject` で転送前拒否、`manual_review` で `unset` 保存（`classificationStatus: 'manual_review_required'`、推論 0 件）。 |
| **AI 許可・送信先限定** | `optional` or `inherit_or_explicit` | `manual_review` | `metadata_only` or `content_excerpt` | `["ext-approved"]` | 未分類（`unset`）かつ `autoEnqueueOnUpload: true` の場合のみ `ai_classification_jobs` へ投入。利用不可・タイムアウト時も許可外ルートへの切替は **0 件**。 |

## 3. 厳格合成ルール（クライアント・子フォルダーは緩められない）

- **機密区分**: `ancestorFloor`（全祖先 `folder_closures` 最大厳格度）× `existingFile.classification` × `requestedClassification`。初版で申告値が `ancestorFloor` より弱い場合は引き上げて `classificationDecision`（`requestedClassification`, `effectiveClassification`, `adjusted`, `reason`, `sourceFolderId`, `policyVersion`）を返す。新版（`new_version` / 既存ファイル同期更新）で既存分類を変更しようとすると `400 CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION` で拒否する。
- **AI モード**: `disabled (0) < metadata_only (1) < content_excerpt (2)` の最小値（テナント上限 × 全祖先チェーン）。
- **許可ルート ID**: サーバー登録済み論理 ID のみ登録可（任意 URL / `apiKey` 指定不可）。複数階層で指定された場合は **積集合**。空集合 `[]` は fail-closed（送信 0 件）。
- **AccessKit `v0.1.0` 管理認可**: `folder_ai_policy` は `sys_admin` / `sec_admin` のみ読取・更新・削除可。`member` / `guest` / API トークン（デフォルト拒否）は `403`。`hardProhibitedFields`: `['providerApiKey', 'signedUrl', 'objectKey']`。

## 4. API エンドポイント

- 保存結果と分類状態の分離照会（API トークン `files:metadata:read` 可）:
  - `GET /v1/oltp/files/:fileId/classification-status`
  - `GET /api/files/:fileId/classification-status`
- 管理者向けポリシー管理・影響確認・滞留ジョブ停止（`sys_admin` / `sec_admin` 限定）:
  - `GET /v1/oltp/governance/folder-ai-policies` / `GET /api/admin/folder-ai-policies`
  - `GET /v1/oltp/governance/folder-ai-policies/:folderId` / `GET /api/admin/folder-ai-policies/:folderId`
  - `PUT /v1/oltp/governance/folder-ai-policies/:folderId` / `PUT /api/admin/folder-ai-policies/:folderId`
  - `DELETE /v1/oltp/governance/folder-ai-policies/:folderId` / `DELETE /api/admin/folder-ai-policies/:folderId`
  - `POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs` / `POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs`

## 5. 監査契約

`audit_logs` および `outbox_events`（`sink: 'retraced'`）に以下を記録する。本文・抽出文字列・署名付き URL・`baseUrl`・`apiKey`・認証情報は一切記録しない。
- `versionId`, `fileVersion`, `policyVersion`, `decisionReason`, `routeId`（論理 ID または `null`）, `destinationZone`, `outcome`

## 6. 移行前の影響確認手順

1. 適用予定フォルダーに対し `GET /v1/oltp/governance/folder-ai-policies/:folderId` を実行し、`affectedFileCount` / `affectedUnclassifiedFileCount` / `effectivePolicy` / 継承元（`*SourceFolderId`）/ `queuedJobCount` を確認する。
2. 既定の他のフォルダーは変更せず、対象の自動保管フォルダーから段階導入する。

## 7. 非同期分類ジョブの制約・リース・再試行ポリシー

- **メタデータ限定推論**: 非同期 `ai_classification_jobs`（`oltp.ai.classify`）は常にメタデータのみ（`excerpt: null`）で推論する。本文抜粋を伴う `content_excerpt` 分類は同期 `POST /v1/oltp/files/:fileId/ai-classify` 経路を利用する。
- **トランザクショナル投入**: `enqueueAiClassificationJobInTx` は `pg-boss` へ同一 PostgreSQL トランザクション内で投入する（`kyselyTxAsBossDb(tx)`）。
- **リース期限回復 & 再試行上限**: `running` ジョブには `lease_token` / `lease_expires_at`（既定 90 秒）を設定する。ワーカー異常終了で期限切れとなったジョブは安全に再取得される。一時障害（`failed`, `completed_at IS NULL`）および保留（`deferred_policy_unavailable`）は `AiClassificationWorker` が指数バックオフで再投入し、`attempts >= max_attempts`（既定 3）に達した時点で終端 `failed` となる。`AiConcurrencyLimitError` は未送信拒否のため `ai_usage_ledger` の日次予算を消費しない。

## 8. AI 停止時の滞留ジョブ安全処理手順 & ロールバック

1. `PUT /v1/oltp/governance/folder-ai-policies/:folderId` で `aiMode: "disabled"` を設定する（`policy_version` が増分され、以後キュー済みジョブは実行前に自動で `cancelled_revoked` へ遷移し推論 0 件）。
2. 待機中・保留中ジョブを即時確定停止したい場合は `POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs` を実行する（`queued` / `deferred_policy_unavailable` を `cancelled_revoked` へ一括遷移・監査記録）。
3. 完全にポリシーを解除する場合は `DELETE /v1/oltp/governance/folder-ai-policies/:folderId` を実行する（未設定互換状態へ復帰）。
4. スキーマのロールバックは `0018_folder_ai_policies.ts` の `down()` で `ai_classification_jobs` → `folder_ai_policies` を逆順削除する。
