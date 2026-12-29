# OLTP 楽観的並行制御・前提条件契約（C-06d / Issue #47）

本ドキュメントは `apps/api-oltp` の `REQUEST_CONTRACTS` 非免除更新系 HTTP ルート（`POST` / `PUT` / `PATCH` / `DELETE` 計 **102** ルート）に対する楽観的並行制御（Optimistic Concurrency）および前提条件契約の正本である。実装の Single Source of Truth は [`apps/api-oltp/src/security/concurrency-contracts.ts`](../../apps/api-oltp/src/security/concurrency-contracts.ts) にあり、単体テスト [`concurrency-contracts.test.ts`](../../apps/api-oltp/tests/unit/concurrency-contracts.test.ts) で `REQUEST_CONTRACTS` と 1 対 1 一致を検証している。

## 1. 分類サマリ

| カテゴリ | ルート数 | 意味 | 版の指定 |
|---|---:|---|---|
| `version_required` | 37 | 人・AI が読んだ内容をもとに更新・削除・承認・確定する入口 | **必須**（条件付き新規作成ルートを除く） |
| `precondition_fixed` | 28 | 待機中ジョブの取消・失効・パージなど前提状態が決まっている操作 | 省略可（同一トランザクション内 `FOR UPDATE` 等で前提検証；アップロード再送は同一内容 200 冪等・異内容/部分チャンクは 409 競合） |
| `tx_latest_only` | 13 | トランザクション内で最新状態を読み直して処理する自動処理・読取専用 POST | 不要 |
| `create_or_append` | 24 | 新規作成・既存内容を変えない追記（コメント投稿・トークン発行等）・未実装/no-op スタブ | 不要 |

## 2. エラー契約

| HTTP | `code` / 状態 | 発生条件 | 主な追加フィールド |
|---:|---|---|---|
| `400` | `EXPECTED_VERSION_REQUIRED` | `version_required` ルート（および条件付き更新モード）で版フィールド（`POST /api/permissions` 更新時は `expectedPermissionId` も含む）が未指定・空・`null` | `error` |
| `400` | `IMPACT_DIGEST_REQUIRED` | 社外共有期限方針の更新で既存の社外共有行を更新する必要があるのに `expectedImpactDigest` が未指定 | `currentVersion`, `currentImpactDigest`, `totalAffectedCount` |
| `409` | `IMPACT_CHANGED` | 社外共有期限方針のプレビュー後に影響対象集合（権限・外部共有リンク・版・期限）が変化したため適用を拒否 | `currentVersion`, `currentImpactDigest`, `totalAffectedCount` |
| `400` | `INVALID_REQUEST` | 版フィールドが不正形式（非整数・0 以下・先頭ゼロ等）、`expectedPermissionId` 不正形式、または `DELETE` のクエリとボディで値が矛盾 | `error` |
| `409` | `VERSION_CONFLICT` | 指定版（または `expectedPermissionId`）が現在の DB 行と不一致 | `currentVersion` / `currentVersionId` / `currentTargetVersion` / `currentRole` / `currentPermissionId`（ノート競合時は `currentVersionNum` / `currentDoc` / `currentUpdatedAt`） |
| `409` | `BASE_VERSION_CONFLICT` | `POST /api/files/upload-init` の `new_version` / `overwrite` で `expectedBaseVersionId` が現行版と不一致 | `currentVersionId` |
| `409` | `UPLOAD_CONTENT_CONFLICT` / `CHUNK_CONFLICT` | `upload-put` または Sync `chunks/:chunkIndex` へ既アップロード済みと異なる内容（または部分登録済みチャンクに対する `upload-put`）を再送。入力・サイズ検証（`upload-put`: `413 PAYLOAD_TOO_LARGE` / `422 SIZE_MISMATCH`、Sync `chunks/:chunkIndex` HTTP 入口層: 非数値・範囲外 `chunkIndex` や `x-chunk-sha256` 未指定時の `400 INVALID_REQUEST` / サイズ上限超過時の `413 PAYLOAD_TOO_LARGE`、Repository 層: `400 INVALID_CHUNK_INDEX` / `422 CHUNK_SIZE_MISMATCH` / `400 INVALID_SHA256` / `422 CHUNK_HASH_MISMATCH`）は採用済みチャンクとの `409` 内容比較より先に実行される。`expectedSha256` が `upload-init` 時に指定されていても、初回成功後の異内容再送は既存チャンク・セッションを保持したまま `409` を返す | `error`（同一内容・全チャンク完全一致の再送は `200` 冪等） |
| `422` | `FILE_HASH_MISMATCH` | 初回 `upload-put`（採用済みチャンクなし）で送信バイト列の SHA-256 が `expectedSha256` と不一致（既存契約: [oltp-upload-operations-contract.md](oltp-upload-operations-contract.md)） | `error`（セッションを `aborted` 化） |
| `409` | `STALE_SUGGESTION` | AI 分類提案の決定時に `files.version` が提案生成時の `file_version` から変化済み | `currentVersion`, `suggestionFileVersion` |
| `200` | `operation.status: 'refused'` / `operation.failureCode: 'TARGET_VERSION_MISMATCH'` | ガバナンス承認決定（`approved`）自体は受理されたが、承認リクエスト作成後に対象ファイル版が変化済みのためホスト確定を拒否 | `operation.status`, `operation.failureCode`（監査を記録し業務確定を行わない。承認要求の `expectedTargetVersion` 不一致は `409 VERSION_CONFLICT`） |

- **無変更保証**: `400 EXPECTED_VERSION_REQUIRED` および `409 VERSION_CONFLICT` では、対象行の更新・成功監査ログ・Outbox イベントのいずれも作成されない。
- **認可・存在・隔離優先**: 権限のない呼び出し元には `403`（または存在隠蔽の `404`）、隔離対象には `403 FILE_QUARANTINED`、存在しない対象・版には `404`、AccessKit 世代失効時には `409 STALE_CONTEXT` を版検査より先に返し、`currentVersion` を漏洩させない。
- **AccessKit との分離**: `PATCH /v1/oltp/governance/tenant-policy`・`PATCH /v1/oltp/governance/dlp-rules/:ruleId`・`PUT /v1/oltp/governance/folder-ai-policies/:folderId` では、`expectedVersion` はエントリー層で抽出・除去してから AccessKit の `enforceWrite` / 許可リスト検証へ渡す。
- **削除後の版番号単調増加・移行・ロールバック（`0020_concurrency_versions`）**: `folder_ai_policies` 削除時は `folders.ai_policy_generation` に `GREATEST(ai_policy_generation, deleted.policy_version)` を保持し、再作成（`expectedVersion: 0`）時は `ai_policy_generation + 1` を採番するため、削除前の旧版要求が再作成後に通ることはない。`0020_concurrency_versions.ts` の `up()` は単一アトミック `DO` ブロック内で移行者権限を確認し（非 `BYPASSRLS` のテーブル所有者では一時的に `FORCE ROW LEVEL SECURITY` を解除して処理直後に復元）、既存の `audit_logs`（`folder_ai.policy_deleted` の `deletedPolicyVersion`）から最大世代をバックフィルするとともに、移行前に削除・再作成されて `policy_version <= ai_policy_generation` となっている既存 `folder_ai_policies` 行を `ai_policy_generation + 1` へ引き上げ、さらに移行前に作成された未完了 Sync セッション（`status = 'open' AND operation_id IS NULL AND expected_sha256 <> repeat('0', 64)`）の `expected_sha256_required` を `true` へ補正する。本番ロールバックは追加列を残したアプリ切り戻しを基本とする（`down → up` は蓄積した世代・権限版を初期化する）。
- **権限の削除→再付与 ABA 防止**: `POST /api/permissions` の既存行更新では `expectedPermissionId` と `expectedVersion` の両方を必須とし、削除・再付与で新しい権限 ID が `version = 1` で作成された後も旧画面からの更新を `409 VERSION_CONFLICT` で拒否する。
- **対象外ルート（`REQUEST_CONTRACTS` 免除）**:
  - `/auth/logout`・`/auth/dev-login`（認証セッション確立・破棄フロー。CSRF Origin および OIDC PKCE / `state` / `nonce` 検証で保護）
  - `/scim/v2/*` の更新系 8 ルート（RFC 7643/7644 プロビジョニング規格エンドポイント。`Users` / `Groups` の `POST`・`PUT`・`PATCH`・`DELETE`。SCIM Bearer トークン検証および IdP 駆動の同期仕様で管理）

## 3. 全 102 更新系ルート一覧

### 3.1 `version_required` (37 ルート)

| ルート | 版フィールド（入力元） | 照合対象カラム | 条件・備考 |
|---|---|---|---|
| `DELETE /api/admin/folder-ai-policies/:folderId` | `expectedVersion` (`query_or_body`) | `folder_ai_policies.policy_version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked policy_version. |
| `DELETE /api/comments/:commentId` | `expectedVersion` (`query_or_body`) | `timeline_entries.projection_version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked visible comment projection_version. |
| `DELETE /api/files/:fileId` | `expectedVersion` (`query_or_body`) | `files.version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked active files.version. |
| `DELETE /api/folders/:folderId` | `expectedVersion` (`query_or_body`) | `folders.version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked active folders.version. |
| `DELETE /api/notes/:fileId` | `expectedVersion` (`query_or_body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked note_documents.current_version_num. |
| `DELETE /api/permissions/:permissionId` | `expectedVersion` (`query_or_body`) | `permissions.version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked permissions.version with active caller share-management authority (bumps authz_epoch). |
| `DELETE /v1/oltp/governance/folder-ai-policies/:folderId` | `expectedVersion` (`query_or_body`) | `folder_ai_policies.policy_version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked policy_version. |
| `DELETE /v1/oltp/governance/retention-policies/:policyId` | `expectedVersion` (`query_or_body`) | `retention_policies.policy_version` | Requires positive integer expectedVersion (query or JSON body) matching locked retention_policies.policy_version. |
| `DELETE /v1/oltp/notes/:fileId` | `expectedVersion` (`query_or_body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked note_documents.current_version_num. |
| `DELETE /v1/oltp/timeline/comments/:entryId` | `expectedVersion` (`query_or_body`) | `timeline_entries.projection_version` | Requires integer expectedVersion >= 1 (query or JSON body) matching locked visible comment projection_version. |
| `PATCH /api/admin/external-share-expiry` | `expectedVersion` (`body`) | `tenant_policies.version` | Requires positive integer expectedVersion matching locked tenant_policies.version (and expectedImpactDigest from preview when existing external shares will be mutated; 409 IMPACT_CHANGED on mismatch) under oltp_folder_hierarchy -> users -> tenants -> tenant_policies lock order. |
| `PATCH /api/comments/:commentId` | `expectedVersion` (`body`) | `timeline_entries.projection_version` | Requires integer expectedVersion >= 1 matching locked visible comment projection_version. |
| `PATCH /api/files/:fileId` | `expectedVersion` (`body`) | `files.version` | Requires integer expectedVersion >= 1 matching locked active files.version. |
| `PATCH /api/folders/:folderId` | `expectedVersion` (`body`) | `folders.version` | Requires integer expectedVersion >= 1 matching locked active folders.version. |
| `PATCH /api/permissions/:permissionId` | `expectedVersion` (`body`) | `permissions.version` | Requires integer expectedVersion >= 1 matching locked permissions.version with active caller share-management authority and external share expiry policy validation (bumps authz_epoch). |
| `PATCH /v1/oltp/files/:fileId/classification` | `expectedVersion` (`body`) | `files.version` | Requires positive integer expectedVersion matching locked active files.version. |
| `PATCH /v1/oltp/governance/dlp-rules/:ruleId` | `expectedVersion` (`body`) | `dlp_rules.version` | Requires positive integer expectedVersion matching locked dlp_rules.version; stripped before AccessKit field enforcement. |
| `PATCH /v1/oltp/governance/retention-policies/:policyId` | `expectedVersion` (`body`) | `retention_policies.policy_version` | Requires positive integer expectedVersion matching locked retention_policies.policy_version. |
| `PATCH /v1/oltp/governance/tenant-policy` | `expectedVersion` (`body`) | `tenant_policies.version` | Requires positive integer expectedVersion matching locked tenant_policies.version; stripped before AccessKit field enforcement. |
| `PATCH /v1/oltp/governance/tenant-policy/external-share-expiry` | `expectedVersion` (`body`) | `tenant_policies.version` | Requires positive integer expectedVersion matching locked tenant_policies.version (and expectedImpactDigest from preview when existing external shares will be mutated; 409 IMPACT_CHANGED on mismatch) under oltp_folder_hierarchy -> users -> tenants -> tenant_policies lock order. |
| `PATCH /v1/oltp/timeline/comments/:entryId` | `expectedVersion` (`body`) | `timeline_entries.projection_version` | Requires integer expectedVersion >= 1 matching locked visible comment projection_version. |
| `POST /api/files/:fileId/versions/:versionId/restore` | `expectedVersion \| expectedCurrentVersionId` (`body`) | `files.version / files.current_version_id` | Requires expectedVersion (integer >= 1) and/or expectedCurrentVersionId matching locked active file row. |
| `POST /api/files/upload-init` | `expectedBaseVersionId` (`conditional_body`) | `files.current_version_id` | New file upload (fail/rename without targetFileId) omits version; new_version/overwrite or targetFileId requires expectedBaseVersionId matching live current_version_id. |
| `POST /api/folders/:folderId/move` | `expectedVersion` (`body`) | `folders.version` | Requires integer expectedVersion >= 1 matching locked active source folders.version. |
| `POST /api/governance/approvals/:requestId/decide` | `expectedTargetVersion` (`body`) | `governance_approval_requests.target_version` | Requires positive integer expectedTargetVersion matching locked approval.target_version and operation.target_version; approved commit verifies live files.version is unchanged. |
| `POST /api/notes/:fileId/versions/:versionNum/restore` | `expectedVersion` (`body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num. |
| `POST /api/permissions` | `expectedPermissionId + expectedVersion` (`conditional_body`) | `permissions.id / permissions.version` | New grant omits expectedPermissionId/expectedVersion (or passes expectedVersion: 0) and creates v1; updating an existing permission role requires both expectedPermissionId matching locked permissions.id AND integer expectedVersion >= 1 matching locked permissions.version (prevents delete+re-grant ABA; bumps authz_epoch). |
| `POST /v1/oltp/ai/suggestions/:suggestionId/decide` | `expectedVersion` (`body`) | `files.version` | Requires positive integer expectedVersion matching locked files.version AND suggestion.file_version; suggestion must still be pending_review. |
| `POST /v1/oltp/files/:fileId/versions/:versionId/restore` | `expectedVersion \| expectedCurrentVersionId` (`body`) | `files.version / files.current_version_id` | Requires expectedVersion (integer >= 1) and/or expectedCurrentVersionId matching locked active file row. |
| `POST /v1/oltp/folders/:id/move` | `expectedVersion` (`body`) | `folders.version` | Requires integer expectedVersion >= 1 matching locked active source folders.version. |
| `POST /v1/oltp/governance/approvals/:requestId/decide` | `expectedTargetVersion` (`body`) | `governance_approval_requests.target_version` | Requires positive integer expectedTargetVersion matching locked approval.target_version and operation.target_version; approved commit verifies live files.version is unchanged. |
| `POST /v1/oltp/notes/:fileId/versions/:versionNum/restore` | `expectedVersion` (`body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num. |
| `POST /v1/oltp/sync/uploads/init` | `expectedFileId + expectedVersion` (`conditional_body`) | `files.id / files.version` | New file creation omits both expectedFileId and expectedVersion; updating an existing file requires both expectedFileId and expectedVersion (400 EXPECTED_VERSION_REQUIRED if only one is provided). If an active file already exists at (folderId, relativePath) and the pair is omitted or mismatches, returns 409 conflict with current fileId and currentVersion. |
| `PUT /api/admin/folder-ai-policies/:folderId` | `expectedVersion` (`body`) | `folder_ai_policies.policy_version` | Requires non-negative integer expectedVersion: 0 requires no existing policy (create-only); >= 1 must match locked policy_version. |
| `PUT /api/notes/:fileId` | `expectedVersion` (`body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num. |
| `PUT /v1/oltp/governance/folder-ai-policies/:folderId` | `expectedVersion` (`body`) | `folder_ai_policies.policy_version` | Requires non-negative integer expectedVersion: 0 requires no existing policy (create-only); >= 1 must match locked policy_version. |
| `PUT /v1/oltp/notes/:fileId` | `expectedVersion` (`body`) | `note_documents.current_version_num` | Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num. |

### 3.2 `precondition_fixed` (28 ルート)

| ルート | 前提条件 |
|---|---|
| `DELETE /api/api-tokens/:tokenId` | API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `DELETE /api/folders/:folderId/purge` | Folder must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock. |
| `DELETE /v1/oltp/admin/scim-tokens/:tokenId` | SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `DELETE /v1/oltp/api-tokens/:tokenId` | API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `DELETE /v1/oltp/files/:fileId/purge` | File must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock. |
| `DELETE /v1/oltp/folders/:folderId/purge` | Folder must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock. |
| `POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs` | Updates only ai_classification_jobs rows with status IN (queued, deferred_policy_unavailable) inside transaction. |
| `POST /api/admin/scim-tokens/:tokenId/revoke` | SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `POST /api/admin/scim-tokens/:tokenId/rotate` | SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `POST /api/api-tokens/:tokenId/rotate` | API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `POST /api/files/:fileId/versions/prune` | Target versions must be non-current and unblocked by legal hold or retention snapshot under file FOR UPDATE lock. |
| `POST /api/files/upload-complete` | Upload session is ready, SHA-256 matches verified object, and pinned expected_base_version_id matches live files.current_version_id under hierarchy lock. |
| `POST /api/governance/operations/:operationId/cancel` | Operation must be in pending_approval status under FOR UPDATE lock; already-canceled returns idempotently without re-mutating. |
| `POST /api/share-grants/:grantId/revoke` | External partner share grant (scope = 'external_partner') must have revoked_at IS NULL under oltp_folder_hierarchy -> users -> tenants -> file_share_grants FOR UPDATE lock; already-revoked returns 409 SHARE_GRANT_ALREADY_REVOKED. |
| `POST /api/trash/bulk-purge` | Targets must be soft-deleted and unblocked by legal hold or retention policy under hierarchy lock. |
| `POST /api/trash/restore` | Target must be soft-deleted (deleted_at IS NOT NULL); conflictStrategy and destination resolved atomically under hierarchy lock. |
| `POST /v1/oltp/admin/scim-tokens/:tokenId/rotate` | SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `POST /v1/oltp/api-tokens/:tokenId/rotate` | API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock. |
| `POST /v1/oltp/files/:fileId/versions/prune` | Target versions must be non-current and unblocked by legal hold or retention snapshot under file FOR UPDATE lock. |
| `POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs` | Updates only ai_classification_jobs rows with status IN (queued, deferred_policy_unavailable) inside transaction. |
| `POST /v1/oltp/governance/legal-holds/:holdId/release` | Legal hold must have status=active under FOR UPDATE lock; already-released returns idempotently without re-mutating. |
| `POST /v1/oltp/governance/operations/:operationId/cancel` | Operation must be in pending_approval status under FOR UPDATE lock; already-canceled returns idempotently without re-mutating. |
| `POST /v1/oltp/governance/share-grants/:grantId/revoke` | External partner share grant (scope = 'external_partner') must have revoked_at IS NULL under oltp_folder_hierarchy -> users -> tenants -> file_share_grants FOR UPDATE lock; already-revoked returns 409 SHARE_GRANT_ALREADY_REVOKED. |
| `POST /v1/oltp/sync/uploads/:sessionId/commit` | Sync upload session is active, all chunks present, SHA-256 matches, and pinned expected_version matches live files.version (locked in tx). |
| `POST /v1/oltp/trash/bulk-purge` | Targets must be soft-deleted and unblocked by legal hold or retention policy under hierarchy lock. |
| `POST /v1/oltp/trash/restore` | Target must be soft-deleted (deleted_at IS NOT NULL); conflictStrategy and destination resolved atomically under hierarchy lock. |
| `PUT /api/files/upload-put/:sessionId` | Upload session exists in tenant, belongs to caller, is pending, and is not expired (locked FOR UPDATE in tx). Size validation (`413 PAYLOAD_TOO_LARGE` / `422 SIZE_MISMATCH`) runs before adopted-content `409` comparison. First-attempt SHA-256 mismatch returns 422 FILE_HASH_MISMATCH and aborts the session; once complete chunks are recorded, retrying with identical chunk count, sizes, and per-chunk SHA-256 returns 200 idempotently without re-mutating, while different or partial chunk content returns 409 UPLOAD_CONTENT_CONFLICT (even if expectedSha256 was set at init) without deleting adopted chunks. |
| `PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex` | Sync upload session is active, owned by caller, not expired, and chunkIndex is within chunkCount (locked FOR UPDATE in tx). Entry-layer validation (`400 INVALID_REQUEST` for non-numeric/out-of-range chunkIndex or missing `x-chunk-sha256`; `413 PAYLOAD_TOO_LARGE` for payload size limit) and repository-layer validation (`400 INVALID_CHUNK_INDEX` / `422 CHUNK_SIZE_MISMATCH` / `400 INVALID_SHA256` / `422 CHUNK_HASH_MISMATCH`) run before adopted-content `409` comparison. Retrying an already-uploaded chunk with identical size and SHA-256 returns 200 idempotently without re-mutating; different content returns 409 CHUNK_CONFLICT. |

### 3.3 `tx_latest_only` (13 ルート)

| ルート | 前提条件 |
|---|---|
| `POST /api/admin/external-share-expiry/preview` | Read-only impact preview computed inside a single REPEATABLE READ tenant transaction snapshot returning paginated inventory and SHA-256 impactDigest. |
| `POST /api/governance/version-retentions/backfill` | Automated backfill reads live retention policies and creates missing version retention snapshots in transaction. |
| `POST /api/trash/restore-preview` | Read-only restore preview evaluated against current DB state in transaction. |
| `POST /v1/oltp/authz/check` | Read-only authorization check evaluated against live DB state inside transaction. |
| `POST /v1/oltp/files/:fileId/ai-classify` | Automated AI classification re-reads live file row and effective folder AI policy inside transaction. |
| `POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview` | Read-only impact preview computed inside a single REPEATABLE READ tenant transaction snapshot returning paginated inventory and SHA-256 impactDigest. |
| `POST /v1/oltp/governance/trash-purge/run` | Scheduled trash purge reads live retention policies, legal holds, and soft-delete timestamps in transaction. |
| `POST /v1/oltp/governance/version-retentions/backfill` | Automated backfill reads live retention policies and creates missing version retention snapshots in transaction. |
| `POST /v1/oltp/internal/delivery/reauthorize` | Read-only data-plane delivery reauthorization evaluated against live DB state inside transaction. |
| `POST /v1/oltp/mcp/audit-and-verify` | Read-only MCP delivery verification evaluated against live authz epoch and version IDs inside transaction. |
| `POST /v1/oltp/storage/gc/run` | Reclaims unreferenced CAS blobs after verifying live DB references inside transaction. |
| `POST /v1/oltp/storage/stats/reconcile` | Recomputes tenant storage stats from live committed DB rows inside transaction. |
| `POST /v1/oltp/trash/restore-preview` | Read-only restore preview evaluated against current DB state in transaction. |

### 3.4 `create_or_append` (24 ルート)

| ルート | 前提条件 |
|---|---|
| `POST /api/admin/scim-tokens` | Creates a new SCIM bearer token. |
| `POST /api/api-tokens` | Creates a new API token. |
| `POST /api/folders` | Creates a new folder row; sibling name uniqueness enforced in DB transaction. |
| `POST /api/governance/events` | Starts an idempotent governance operation and pins live target_version under FOR UPDATE lock. |
| `POST /api/governance/rules` | Publishes a new immutable governance rule revision. |
| `POST /api/governance/workflows` | Publishes a new immutable governance workflow revision. |
| `POST /api/items/:itemType/:itemId/timeline/comments` | Appends a new comment with persistent idempotency key (submissionId). |
| `POST /api/notes` | Creates a new native note (idempotent via idempotencyKey). |
| `POST /api/notes/:fileId/attachments` | Appends an immutable content-addressed image attachment to an active note. |
| `POST /api/recents/touch` | Authenticated UI no-op stub returning 200 (no DB writes). |
| `POST /api/sync/ws-ticket` | Unimplemented WebSocket ticket stub returning 501 REALTIME_WS_UNSUPPORTED (no DB writes). |
| `POST /v1/oltp/admin/scim-tokens` | Creates a new SCIM bearer token. |
| `POST /v1/oltp/api-tokens` | Creates a new API token. |
| `POST /v1/oltp/audit/viewer-token` | Issues a short-lived Retraced audit viewer token. |
| `POST /v1/oltp/files/:fileId/delivery-ticket` | Issues a short-lived signed delivery ticket for the currently authorized file/version. |
| `POST /v1/oltp/folders` | Creates a new folder row (idempotent via idempotencyKey); sibling name uniqueness enforced in DB transaction. |
| `POST /v1/oltp/governance/events` | Starts an idempotent governance operation and pins live target_version under FOR UPDATE lock. |
| `POST /v1/oltp/governance/legal-holds` | Creates a new active legal hold record. |
| `POST /v1/oltp/governance/retention-policies` | Creates a new retention policy record. |
| `POST /v1/oltp/governance/rules` | Publishes a new immutable governance rule revision. |
| `POST /v1/oltp/governance/workflows` | Publishes a new immutable governance workflow revision. |
| `POST /v1/oltp/notes` | Creates a new native note (idempotent via idempotencyKey). |
| `POST /v1/oltp/notes/:fileId/attachments` | Appends an immutable content-addressed image attachment to an active note. |
| `POST /v1/oltp/timeline/comments` | Appends a new comment with persistent idempotency key (submissionId). |

## 4. クライアント移行ガイド

- 更新・削除・復元・承認決定時は、直前に取得した版（`version` / `currentVersionId` / `projectionVersion` / `currentVersionNum` / `policyVersion` / `targetVersion`）を必ず送信する。
- `POST /v1/oltp/sync/uploads/init` で既存ファイルを更新するクライアントは、`expectedFileId` と `expectedVersion` の**両方**を必ず送信する（片方のみの指定は `400 EXPECTED_VERSION_REQUIRED`）。値は `/v1/oltp/sync/bootstrap`・`/v1/oltp/sync/delta` または `409` 競合応答の `fileId` / `currentVersion` から取得する（`crates/files-sync` はすでに両方を送信済み）。
- `POST /api/permissions` で新規付与時は `expectedPermissionId` / `expectedVersion` を省略または `expectedVersion: 0`、既存行のロール変更時は取得済み `id`（`expectedPermissionId`）と `version`（`expectedVersion >= 1`）の両方を送信する。`DELETE /api/permissions/:permissionId` は `?expectedVersion=<n>` または JSON body で送信する。
- `PUT /api/admin/folder-ai-policies/:folderId`・`PUT /v1/oltp/governance/folder-ai-policies/:folderId` で新規作成時は `expectedVersion: 0`、更新時は現行 `policyVersion`（`>= 1`）を送信する。
- `409 VERSION_CONFLICT` / `409 BASE_VERSION_CONFLICT` 受信時は、最新状態をサーバーから再取得し、差分を利用者へ提示したうえで再試行する（自動上書き禁止）。
- `apps/web` の `uploadWorkspaceFile` は 100 MiB（104,857,600 bytes）以上で `expectedBaseVersionId` / `targetFileId` が明示指定された場合、未対応経路での欠落を防ぐため fail-closed で停止する。`FileDropzoneUploader` は 100 MiB 未満の単一 PUT `new_version` アップロードで利用者が見ている基準版（`targetFileId`・`expectedBaseVersionId`）を取得・送信し、通常リトライ時も取得済みの基準版を維持する（100 MiB 以上は単一 PUT 専用 precondition を自動付与しないため Edge の multipart `new_version` 経路を維持しつつ、OLTP には `/api/files/multipart/init` が存在しないため fail-closed）。競合時は、`FileDropzoneUploader` が `409 BASE_VERSION_CONFLICT` / `400 EXPECTED_VERSION_REQUIRED` / `409 FILE_CONFLICT` を、`PermissionsModal`・`TimelineKitPanel`・`AdminGovernanceApprovalsSection` が `409 VERSION_CONFLICT` および `400 EXPECTED_VERSION_REQUIRED`（承認画面は `OPERATION_ALREADY_TERMINAL` / `OPERATION_ALREADY_COMMITTED` / `APPROVAL_EXPIRED` / `refused / TARGET_VERSION_MISMATCH` も明示）を処理し、最新状態をサーバーから再取得・表示した上で自動上書きを行わず利用者の明示操作で再適用する（コメント編集で `400 EXPECTED_VERSION_REQUIRED` を受信した際は、再取得版が試行時と同じ版番号でも再適用可能とする）。
