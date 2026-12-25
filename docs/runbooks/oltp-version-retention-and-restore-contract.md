# Enterprise OLTP — Version Retention, Restore & Purge Contract (`0019_version_retention_restore`)

対象: GitHub Issue #4（`apps/api-oltp`, Migration `0019_version_retention_restore.ts`, `FORCE RLS` 45 → 47 テーブル）。

## 1. 現行保証範囲の可視化（Guaranteed vs Unknown / Out of Scope）

| 項目 | 現行仕様・保証内容 | 保証区分 |
|---|---|---|
| 通常削除（ゴミ箱移動） | `files.deleted_at`（UTC）または親フォルダ `folders.deleted_at`（UTC）を記録して通常一覧・配信から非表示化。オブジェクト実体は即時削除しない。 | アプリケーション保証 |
| ゴミ箱保持の起算点 | `files.deleted_at`（または削除済み祖先フォルダの最も古い `folders.deleted_at`）+ `tenant_policies.trash_retention_days`（既定 30 日、1..365 日）。期限到来（`now >= cutoff`）は**削除可能**であり、削除済みとは区別する。 | アプリケーション保証 |
| 版別の保持期限スナップショット | 新規確定した版（`sync/commit`・`upload-complete`・版復元 CoW）および版参照の引き継ぎ（フォルダ移動の分類昇格・Draflow・リネーム・分類変更）ごとに、前版の最長 `retain_until` を引き継ぎつつ適用中 `retention_policies` の最長期限を `file_version_retentions`（`anchored_at`, `retain_until` UTC, `policy_version`）に固定記録。 | アプリケーション保証 |
| 短縮・改変・直接削除の禁止 | DB トリガ `trg_prevent_version_retention_shortening`（`tenant_id`, `file_id`, `version_id`, `file_version`, `anchored_at` 不変・`retain_until` 短縮禁止）および `trg_prevent_direct_version_retention_delete`（親 `file_objects` 存在中の直接 `DELETE` 禁止）＋ `CHECK (retain_until > anchored_at)`。 | アプリケーション + DB 強制 |
| 既存版・動的ポリシーとの優先関係 | 自動遡及スナップショットは作らない。管理者の明示操作 `POST /v1/oltp/governance/version-retentions/backfill` のみ（既存 `anchored_at` 不変・短縮禁止）。有効な動的 `retention_policies` が存在する場合、未スナップショット版にも削除判定で動的保護（起算点は `file_objects.created_at` / `files.created_at` の新しい方）が適用され、`GET /versions` の `retention.status` も同じ判定を返す。 | アプリケーション保証 |
| 旧版の扱い | 明示的な旧版整理（`POST /v1/oltp/files/:fileId/versions/prune`）またはファイル完全削除まで保持。保護中（Legal Hold / `now < retain_until`）・隔離（`quarantined` 非管理者）・最新版は削除不可。削除された CAS blob が `ref_count = 0` または legacy tombstone になった場合は `OLTP_CAS_GC_QUEUE` を即時エンキュー。 | アプリケーション保証 |
| 復元権限・連携主体分離 | 版復元はアクティブな人間主体かつ `item.upload_version` + `item.edit_content` 必須。ゴミ箱復元は `trash.restore` 必須（直接ファイル権限含む、削除済み祖先チェーン経由は拒否）。`guest` は `confidential` の版保持メタデータ/プレビューおよび `retention-guarantees` へのアクセス拒否（`403`）。API トークンは `GET /versions` の読取のみで復元・削除不可（`403`）。 | アプリケーション保証 |
| 復元時の同一性検証・TOCTOU 防止 | 0 バイトは `length = 0`、非 0 バイトは `length = expectedSize + 1` で切り詰め・末尾追記の両方を検知し、定数時間 SHA-256 照合。コミット TX 内で `expectedVersion` / `pre.fileRow.version` 再検証、ソース `file_objects FOR UPDATE`、CAS `storage_blobs FOR UPDATE` / 非 CAS `storage_blob_deletions` tombstone 確認を実施。欠損（`409 VERSION_OBJECT_MISSING`）・不一致（`422 VERSION_HASH_MISMATCH`）時は他版へ置換せず `incidentId` 付きで fail-closed。 | アプリケーション保証 |
| Nobita ネイティブ文書 | `note_versions` は `file_objects` とは別テーブルのため `file_version_retentions` の直接対象外（ファイル本体レベルの Legal Hold / ゴミ箱保持で保護）。 | 別管理 |
| ストレージ側ライフサイクル設定 | R2 / S3 側バケットの自動削除・階層移動・バージョニング設定は Control Plane DB 外のため検知不能。 | **不明 / 保証なし** |
| 物理的改ざん防止（WORM / Object Lock） | ストレージ管理者やインフラ権限者による直接削除からの保護は提供しない。 | **対象外 / 保証なし** |
| 法令適合認定 | 本機能は運用上の保持・復元制御であり、法的・規制上のコンプライアンス認定ではない。 | **対象外 / 保証なし** |
| 災害復旧（PITR / DR） | [oltp-backup-pitr-and-benchmark.md](./oltp-backup-pitr-and-benchmark.md) で別管理。 | 別基盤（対象外） |

## 2. 境界判定セマンティクス（固定時計対応）

- `now < retain_until`（または有効な動的ポリシー期限内 / Legal Hold）: **`protected`**（手動完全削除・旧版整理・親フォルダー/一括完全削除・定期パージのすべてで遮断 / スキップ）
- `now >= retain_until`（かつ動的ポリシー / Legal Hold なし）: **`eligible_for_deletion`**（削除可能。実際に削除完了するまで「削除済み」とはみなさない）
- スナップショットなし（かつ動的ポリシー / Legal Hold なし）: **`no_guarantee`**

## 3. 一括削除・`dryRun`・中断再実行の冪等性・定期パージ

- `folder_purge` は `deleted_at` / 子孫ファイル参照の前にフォルダ可視性（不可視 `404`）と `trash.purge`（不足 `403`）を強制し、フォルダ本体削除時に監査・Outbox・`sync_changes`・`permissions` 掃除・`authz_epoch` 更新を同一 TX で実行する。
- `dryRun: true` は **`purge_jobs` へ永続化せず**、本実行の `operationId` をブロックしない。各対象アイテムに対して実削除と同等の可視性・`trash.purge`・`deleted_at`・`quarantined` チェック後に保持判定を行う。
- `dryRun: false` の `purge_jobs`（`UNIQUE (tenant_id, operation_id)`）は `requested_by` / 管理者隔離と `payloadHash`（`jobKind`, `targetFolderId`, `fileIds`）一致を検証し、不一致・他ユーザー再利用は `409 IDEMPOTENCY_CONFLICT`。
- `DELETE .../folders/:folderId/purge` で `operationId` 未指定時はランダム UUID を生成する。
- `OLTP_RETENTION_PURGE_QUEUE` は `RetentionPurgeWorker`（[server.ts](../../apps/api-oltp/src/server.ts) 起動時接続）で消費し、`runScheduledTrashPurgeCycle` は保護済みファイルの先頭飢餓を避けつつゴミ箱フォルダ配下ファイル（`files.deleted_at IS NULL`）と期限到来済み空ゴミ箱フォルダも回収する。

## 4. AccessKit `v0.1.0` 保護境界

- `version_retention_record` は `classification` 属性と `deny_guest_confidential_version_retention` および `hardProhibitedFields: ['objectKey', 'signedUrl', 'storageBucket']` を適用し、内部ストレージキーや署名 URL を返却しない。

## 5. 移行・安全停止・ロールバック

- 機能停止（保持方針の `enabled = false` または削除）を行っても、確定済み `file_version_retentions.retain_until` は引き続き保護判定で強制される。
- `0019_version_retention_restore.ts` の `down()` はトリガ・`file_version_retentions`・`purge_jobs`・追加列を削除する（ロールバック前に保持期限スナップショットのバックアップを必須とする）。
