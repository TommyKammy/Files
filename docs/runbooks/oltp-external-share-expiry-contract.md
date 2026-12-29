# Enterprise OLTP 社外共有期限方針・切替・ロールバック契約（`C-03b` / Migration `0021`）

本契約書は `apps/api-oltp` におけるテナント別社外共有期限方針（Issue #46 PR 1/2 / `0021_external_share_expiry.ts`）の技術契約、移行完了基準、残留ウィンドウ、およびロールバック時のデータ保全要件を定義する。管理 UI（PR 2/2）および利用組織固有の運用体制・人員配置は本書の対象外。

## 1. ポリシーモードと全入口期限強制（`C-03b`）

- **モード**: `tenant_policies.external_share_expiry_mode` は `'required'`（マイグレーション既定値）・`'optional'`・`'disabled'` の 3 値。
  - `external_share_max_expiry_days` は `1..3650` の整数または `NULL`（`'disabled'` では DB CHECK 制約により `NULL` 強制）。
  - preview および `PATCH` リクエストでは `mode` が必須であり、省略された `maxDays` は `null` として扱う。
  - `'required'` からの緩和（`'optional'` / `'disabled'` への変更、または上限日数の延長・解除）には `reason`（1〜1,000 文字）を必須とし、`audit_logs` とは分離した `tenant_policy_change_history`（`FORCE RLS`）へ永続化する。
- **全入口共通の期限判定**: 設定モードに関わらず、`permissions` は `permissionNotExpiredSql('p', asOf)`（`expires_at IS NULL OR expires_at > asOf`）、`file_share_grants` は `revoked_at IS NULL AND (expires_at IS NULL OR expires_at > asOf)` で fail-closed 判定する。
- **個別早期失効**:
  - `DELETE /api/permissions/:permissionId`（`expectedVersion` 必須）の応答・監査契約:
    - **存在しない権限／対象／非 `active` なアップロード中ファイル**: `404 NOT_FOUND`（`permission.delete_denied` 監査は記録しない）。
    - **有効（非ゴミ箱）リソース**: `accessMode !== 'full'` または `permission.manage` 欠落の呼出元は `403 MANAGE_PERMISSION_REQUIRED`（拒否監査を記録し、ミドルウェアで `404` には変換しない）、`co_owner` による `owner` 権限削除は `403 FORBIDDEN`（拒否監査）、唯一の永続 `owner` 削除は `409 LAST_OWNER_LOCKOUT`。
    - **ゴミ箱内／削除済み祖先配下リソース**: 有効な `owner` / `co_owner` 権限もテナント管理者権限も持たない呼出元には隠蔽 `404 NOT_FOUND` を返し、`permission.delete_denied` ブロック監査を記録する。`co_owner` による `owner` 権限削除は `403 FORBIDDEN`、唯一の永続 `owner` 削除は `409 LAST_OWNER_LOCKOUT`。
  - `POST /v1/oltp/governance/share-grants/:grantId/revoke` / `POST /api/share-grants/:grantId/revoke` は `scope = 'external_partner'` のみ対象とし、それ以外は隠蔽 `404 SHARE_GRANT_NOT_FOUND` を返す。

## 2. Migration `0021` 切替・既存棚卸し・バックフィル・完了基準

### 2.1 スキーマ移行直後の状態

`0021_external_share_expiry.ts` の `up()` 適用だけでは、`tenant_policies.external_share_expiry_mode` は既定値 `'required'` となる。`permissions.expires_at` は本マイグレーションで新設されるため既存行は初期値 `NULL` となる一方、`file_share_grants.expires_at` は `0006_draflow_governance_workflows.ts` から存在し、既存の有限期限値は保持され、従来の無期限（`NULL`）グラントのみが `NULL` のまま残る。

- 新規の社外共有付与および更新は `'required'` の下で即座に期限必須（未指定は `400` で拒否）。
- 未バックフィルの既存 `expires_at IS NULL` 行は、明示的なバックフィルまたは個別失効が行われるまで有効のまま残る（スキーマ適用のみでは既存無期限共有は解消されない）。

### 2.2 テナント別切替手順と完了基準

| 段階 | 呼び出し API | 技術要件・判定基準 |
|---|---|---|
| 1. 既存棚卸し | `POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview`（または `POST /api/admin/external-share-expiry/preview`） | 必須 `mode` と任意の `maxDays`（省略時 `null`）を指定し、`REPEATABLE READ` で未期限（`expires_at IS NULL`）または新上限超過の社外共有件数・`currentPolicy`・`currentVersion`・`impactDigest` を取得する。 |
| 2. 明示バックフィル適用 | `PATCH /v1/oltp/governance/tenant-policy/external-share-expiry`（または `PATCH /api/admin/external-share-expiry`） | 必須 `mode`・任意の `maxDays`（省略時 `null`）・`expectedVersion`・`expectedImpactDigest`・`backfillExpiresAt` を渡して原子更新する（既に `mode === 'required'` の状態でもバックフィル単独実行が可能）。永続 `owner` が 0 件になる場合は `409 LAST_OWNER_LOCKOUT`、競合時は `409 VERSION_CONFLICT` / `409 IMPACT_CHANGED`。 |
| 3. 適用後照合（完了基準） | 目標の `mode` / `maxDays` で上記 preview API を再実行 | **以下 3 条件すべて**を満たした時点で当該テナントの切替完了と判定する: (a) `currentPolicy` が意図した `mode`・`maxDays` と一致、(b) `currentVersion` が直前の `PATCH` 応答版と一致（または途中変更を明示再照合済み）、(c) `totalAffectedCount === 0`（`'required'` の場合は `totalNoExpiryCount === 0` も確認）。 |

- 上記条件のいずれかを満たさないテナントは「未バックフィル残存」または「方針不一致」として区別し、スキーマ移行完了や別方針に対する `totalAffectedCount === 0` と混同しない。

## 3. 失効の基準時刻・進行中操作・配送・同期更新と残留ウィンドウ（`SEC-08` / `AC-12`）

- **評価点ごとの DB 基準時刻（アプリ側時計ずれ耐性）**:
  - **トランザクション開始時 DB `now()` を使う読取経路**: `asOf` を省略する `resolveTargetAccess` / `permissionNotExpiredSql` 呼出（例: `sync/bootstrap`、`sync/delta`）。Web BFF 同期ルートは `REPEATABLE READ` を明示指定し、ネイティブ OLTP 同期ルートは既定のトランザクション分離レベル（`READ COMMITTED`）で動作するため、両者のスナップショット保証は同一ではない。
  - **トランザクション冒頭で DB `clock_timestamp()` を取得する読取経路**: `previewTrashRestore` は階層ロック・行ロックを取得せず、トランザクション開始直後（ユーザー・対象読込前）に `readDbClockTimestampInTx` で DB 時刻を取得して全スコープ判定に伝播させる。
  - **ロック取得後 DB `clock_timestamp()`（`readDbClockTimestampInTx`）を使う変更・再検証経路**: フォルダ作成/移動（およびリプレイ）、アップロード初期化/完了/リプレイ、Nobita Notes 作成/保存/削除/添付登録、Timeline 投稿/編集/削除/リプレイ、Draflow トリガー/承認決定/キャンセル/業務確定、ゴミ箱復元/完全削除、権限付与/更新/失効、社外共有グラント失効、ポリシー一括更新。
  - **配送チケット発行・再認可（`issueDeliveryTicket` / `reauthorizeDelivery`）**: 入口で DB `clock_timestamp()` を 1 回取得してグラント・アクセス・epoch 検査へ伝播させる。再認可後はゲートウェイ側でオブジェクト取得・整合性検証・DLP 検査・必要に応じた透かし付与を経て HTTP 応答を送出するため、送出前の処理区間が残る（実測値は未計測）。
  - **進行中の HTTP ストリーミング**: 既に開始・応答送出中の転送バイト列は途中で強制切断しないため、残留ウィンドウは進行中転送の完了時間までに制限される（Staging 規模での実測値は未計測）。
- **同期フィードとクライアント epoch 更新**:
  - **`permissions` の変更（付与・更新・失効・一括バックフィル）**: 同一トランザクションで対象ユーザーの `users.permission_epoch`・`tenants.authz_epoch` を更新し、`sync_changes` を記録する。
  - **`file_share_grants` のみの変更（グラント単独バックフィル・`external_partner` 個別失効）**: `tenants.authz_epoch` を更新し `sync_changes` を記録する一方、`users.permission_epoch` は変更しない。
  - `GET /v1/oltp/auth/me` は期限考慮の `accessEpoch` と、2 要素の `governanceAccessEpoch` を分離して返却する。
  - `/api/sync/delta` は古い `authzEpoch` に対し `resetRequired: true`（`changes: []`）を返す。`/v1/oltp/sync/delta` は先に同期ルート認可を検証するため、権限喪失時は epoch 比較前に `403` または `404` となり、同期ルート認可が通った場合のみ古い `authzEpoch` に対し `resetRequired: true`（`changes: []`）を返す。クライアントは次回リクエスト / `sync/delta` 取得時に最新状態へ収束する（外部ネットワーク遅延を含むエンドツーエンドの収束 SLA は未計測）。
- **劣化・再試行契約**:
  - `503 AUDIT_CAPACITY_HALT`（監査容量超過）時は部分コミットせず fail-closed で停止する。
  - `409 IMPACT_CHANGED` / `409 VERSION_CONFLICT` 時は再プレビュー / 再取得を行ったうえで再実行する。
- **復元時の再有効化検知（`AC-48`）**: 期限切れ後に更新（再有効化）された権限は `permissions.reactivated_at`（DB 時刻）を記録する。`computeExpandsSharingScopeInTx` は、評価時点でなお有効（`permissionNotExpiredSql('p', refNow)`）かつ `reactivated_at IS NOT NULL AND reactivated_at > trashedAt`（厳密に削除時刻より後、`>`）である場合に `previewTrashRestore` / `restoreFromTrash` および `trash.restore` 監査で `expandsSharingScope: true` を報告する（削除後に再有効化しても復元前に再度期限切れとなった権限単独では `true` にならない）。

## 4. ロールバックとデータ保全

`apps/api-oltp/src/db/migrations/0021_external_share_expiry.ts` の `down()` は以下をすべて削除（破壊的変更）する。

- テーブル `tenant_policy_change_history`
- 列 `permissions.expires_at` / `permissions.reactivated_at` および索引 `idx_permissions_expires_at`
- 列 `tenant_policies.external_share_expiry_mode` / `tenant_policies.external_share_max_expiry_days` および関連 CHECK 制約

期限情報または緩和理由履歴を保全する必要がある場合、`down()` 実行前に上記テーブル・列の論理バックアップ／エクスポートを取得すること。
