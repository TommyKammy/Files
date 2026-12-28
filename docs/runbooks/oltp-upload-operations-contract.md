# OLTP Upload Operations Contract & Retry Runbook (Issue #2)

## 1. Scope

This document defines the HTTP contract, idempotency guarantees, TTL/retention policies, historical `versionId` retrieval rules, and AccessKit `protector-json` boundaries for `upload_operations` (`migration 0017_upload_operations`, 43rd `FORCE RLS` table).

- **Related contract**: [oltp-optimistic-concurrency-contract.md](./oltp-optimistic-concurrency-contract.md) (C-06d optimistic concurrency & precondition matrix across all 95 mutating HTTP routes).
- **Target endpoints (Web BFF / API token compatible)**:
  - `POST /api/files/upload-init` (optional `operationId`, `expectedSha256`, `targetFileId`, `classification`; `expectedBaseVersionId` required when overwriting an existing file via `new_version`/`overwrite` or specifying `targetFileId`)
  - `PUT /api/files/upload-put/:sessionId`
  - `POST /api/files/upload-complete` (accepts `{ versionId }`, `{ operationId }`, or both)
  - `GET /api/upload-operations/:operationId`
  - `GET /api/files/:fileId/versions`
  - `GET /api/files/:fileId/versions/:versionId/content-url`
  - `GET /api/files/:fileId/versions/:versionId/content`
- **Control Plane endpoints**:
  - `GET /v1/oltp/upload-operations/:operationId`
  - `GET /v1/oltp/files/:fileId/versions`
  - `POST /v1/oltp/files/:fileId/delivery-ticket` (optional `versionId`)
  - `POST /v1/oltp/internal/delivery/reauthorize` (forwards `pinnedVersionId`)

## 2. Size Limits vs Chunked Sync API

| API Surface | Max Size | Chunking | Intended Use |
| --- | ---: | --- | --- |
| `/api/files/upload-init` → `upload-put` → `upload-complete` | **100 MiB** | Server splits internally into 4 MiB chunks | Web UI / API clients / idempotent single-PUT uploads |
| `/v1/oltp/sync/uploads/init` → `chunks/:idx` → `commit` | Multi-chunk | Client uploads up to 4 MiB chunks directly | Desktop sync CLI (`files-sync`), large/resumable uploads |

## 3. Idempotency & Request Fingerprint Contract

- **Idempotency key**: `(tenant_id, actor_id, operation_id)` (composite primary key).
  - `operation_id` must be a valid UUID string (normalized to lowercase).
  - Scoped to the stable `actor_id` (`users.id`), **NOT** the API token ID. Rotating or re-issuing an API token for the same actor and folder preserves idempotency.
- **Request fingerprint** (`SHA-256` of canonical JSON):
  - Includes: `folderId`, `targetFileId`, `fileName`, `sizeBytes`, `mimeType`, `classification`, `conflictPolicy`, `expectedBaseVersionId`, `expectedSha256`.
  - Deliberately **excludes** `apiTokenId` and volatile HTTP headers.
  - Reusing the same `operationId` with different parameters returns **`409 OPERATION_ID_CONFLICT`**.
- **Concurrency convergence**:
  - `upload-init` and `upload-complete` acquire `pg_advisory_xact_lock(hashtextextended('upload_op:' || tenant_id || ':' || actor_id || ':' || operation_id, 0))`.
  - 10 concurrent identical `upload-init` requests converge to exactly **1** `upload_operations` row and **1** `sync_upload_sessions` reservation.
- **Optimistic version concurrency**:
  - `expectedBaseVersionId` is only allowed when `conflictPolicy: "new_version"` (or legacy alias `"overwrite"`) or when `targetFileId` is specified (otherwise returns `400 INVALID_REQUEST`).
  - When overwriting an existing file via `new_version`/`overwrite` (or when `targetFileId` is specified), `expectedBaseVersionId` is **required** — omitting it fails closed with **`400 EXPECTED_VERSION_REQUIRED`**. New file creation (`fail` / `rename` without `targetFileId`) continues to omit `expectedBaseVersionId`.
  - When supplied, `expectedBaseVersionId` must match the target file's current `version_id` (`files.current_version_id`); otherwise `upload-init` fails with **`409 BASE_VERSION_CONFLICT`** including the `currentVersionId` reload hint (while preserving uniform wording to avoid filename-existence oracles on unauthorized paths).
  - Metadata-only version increments (rename / move / tag / quarantine / classification elevation) also mint a new `file_objects.version_id` and keep `files.current_version_id` synchronized.
- **Classification floor & `new_version` immutability**:
  - On new file creation, `classification` on `upload-init` may elevate sensitivity above the parent folder's classification label, never silently downgrade below it.
  - On `conflictPolicy: "new_version"`, specifying a `classification` different from the existing file's classification fails closed with **`400 CLASSIFICATION_CHANGE_NOT_ALLOWED_ON_VERSION`** (use the dedicated classification API).
- **Conflict policy validation**:
  - Invalid `conflictPolicy` values (other than `fail`, `rename`, `new_version`, or legacy alias `overwrite`) return `400 INVALID_REQUEST`.
  - Under concurrent create races, `conflictPolicy: "rename"` allocates a collision-free name (preserving the extension within 255 chars) inside `commitSyncUpload`.

## 4. State Machine, TTL & Retention

```
pending ──(upload-put OK)──▶ verifying ──(upload-complete OK)──▶ completed (terminal)
   │                             │
   ├──(hash mismatch / chunk)────┴──▶ failed (retryable: true)
   ├──(conflict/authz/note)──────┴──▶ failed (retryable: false)
   └──(session TTL elapsed)──────┴──▶ expired (retryable: true)
```

> Note: `PUT /api/files/upload-put/:sessionId` returning `422 SIZE_MISMATCH` keeps the session `open` and operation `pending` so the caller can immediately re-PUT the expected byte length without re-initializing.

- **Upload session TTL**: **15 minutes** (`sync_upload_sessions.expires_at`).
- **Operation record retention**: **7 days** (`upload_operations.retention_until >= expires_at`; cleanup uses `FOR UPDATE SKIP LOCKED` batches and never deletes an actively retried non-expired `pending`/`verifying` row).
- Re-submitting `upload-init` with the same `operationId` and fingerprint:
  - `completed` → `200 OK` (`replayed: true`, `uploadUrl: null`, cached `operation.result`).
  - `pending` / `verifying` (session still open) → `200 OK` (`replayed: true`, re-binds `sync_upload_sessions.api_token_id` on token rotation after live token + folder ACL verification).
  - `expired` or `failed` (`retryable: true`) → opens a fresh 15-minute session and resets status to `pending` (`replayed: false`).
  - `failed` (`retryable: false`) → returns `409` with the original `failureCode`.

## 5. Server-Side Integrity Verification

- If `expectedSha256` (64 hex chars) is provided in `upload-init` (or on any Sync session initialized via `/v1/oltp/sync/uploads/init`), `sync_upload_sessions.expected_sha256_required` is set to `true` and `upload-put` does **not** overwrite `expected_sha256`.
- `upload-put` verifies actual uploaded bytes in constant time (`hexEqualConstantTime`):
  - **First-attempt mismatch** (no chunks adopted on the session yet, including same byte length with different content): aborts session, sets `upload_operations` to `failed` (`failureCode: "FILE_HASH_MISMATCH"`, `retryable: true`), and returns **`422 FILE_HASH_MISMATCH`**. Existing committed version remains latest.
  - **Post-adoption retry** (once complete chunks have already been recorded on the session, or partial chunks exist from the Sync chunk endpoint): retrying with identical chunk count, sizes, and per-chunk SHA-256 returns idempotent **`200 OK`** without re-mutating; retrying with different or partial content (including same byte length, even when `expectedSha256` was pinned at init) returns **`409 UPLOAD_CONTENT_CONFLICT`** while keeping the session `open`, preserving adopted chunks, and leaving `upload_operations` in `verifying` (no `upload_operation.failed` audit emitted).

## 6. Retry & Crash Recovery Examples

### 6.1 Initial Upload (New File)

```bash
OP_ID="11111111-2222-4333-8444-555555555555"
SHA256="$(shasum -a 256 ./report.pdf | awk '{print $1}')"
SIZE="$(wc -c < ./report.pdf | tr -d ' ')"

curl -sS -X POST "$BASE_URL/api/files/upload-init" \
  -H "Authorization: Bearer $API_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{
    \"folderId\": \"$FOLDER_ID\",
    \"fileName\": \"report.pdf\",
    \"mimeType\": \"application/pdf\",
    \"sizeBytes\": $SIZE,
    \"expectedSha256\": \"$SHA256\",
    \"conflictPolicy\": \"fail\",
    \"operationId\": \"$OP_ID\"
  }"
```

### 6.2 Crash Recovery (Lost Response / Restart)

```bash
# 1. Re-query operation status strictly as the owning actor
curl -sS "$BASE_URL/api/upload-operations/$OP_ID" \
  -H "Authorization: Bearer $API_TOKEN"

# 2. Interpret status:
# - status == "completed"             -> done; use operation.result.fileId / versionId
# - status == "pending" && uploadUrl  -> PUT bytes to uploadUrl, then POST /api/files/upload-complete
# - status == "verifying"             -> POST /api/files/upload-complete with { "operationId": "$OP_ID" }
# - status == "expired" or retryable  -> re-POST /api/files/upload-init with the exact same OP_ID & payload
# - status == "failed" && !retryable  -> stop; inspect operation.failureCode (e.g. FILE_CONFLICT, FORBIDDEN)
```

### 6.3 Idempotent Complete

```bash
curl -sS -X POST "$BASE_URL/api/files/upload-complete" \
  -H "Authorization: Bearer $API_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{ \"operationId\": \"$OP_ID\" }"
# First commit: 201 Created (replayed: false)
# Replay:       200 OK      (replayed: true, zero duplicate file_objects / audit_logs / sync_changes / stats)
```

## 7. Historical Immutable `versionId` Retrieval

- Every committed row in `file_objects` has an immutable UUID `version_id` (`UNIQUE (tenant_id, file_id, version_id)`).
- `GET /api/files/:fileId/versions` and `GET /v1/oltp/files/:fileId/versions` return `currentVersionId` and per-version `versionId`.
- `GET /api/files/:fileId/versions/:versionId/content-url` and `.../content`:
  - Always query `file_objects` strictly by `(tenant_id, file_id, version_id)`.
  - Return **`404 FILE_VERSION_NOT_FOUND`** when missing — never silently substitute the latest version.
  - When Data Plane Gateway is configured, `issueDeliveryTicket` signs `pinnedVersionId`, and the Rust `files-data-plane-gateway` forwards `pinned_version_id` to `POST /v1/oltp/internal/delivery/reauthorize`, which pins the exact historical `(file_version, version_id)` row.

## 8. Security & AccessKit Boundaries

- **Owner-only read**: `upload_operation` uses AccessKit `v0.1.0` policy `grant_owner_upload_operation_read` (`ownerId eqPrincipalId`). Even `sys_admin` / `sec_admin` cannot read another actor's operation (`404 UPLOAD_OPERATION_NOT_FOUND` on query).
- **Live re-authorization**: Both `GET /api/upload-operations/:operationId` and replayed `upload-init`/`upload-complete` hold a `FOR SHARE` lock on `api_tokens` (when using an API token) and re-verify live folder ACL capabilities before returning metadata.
- **No secret persistence**: `upload_operations` never stores presigned storage URLs or `object_key`. `AccessKit` `protector-json` enforces `hardProhibitedFields: ['signedUrl', 'objectKey']`.
- **Required scopes**:
  - Creating a new file (`target_file_id IS NULL`): `files:create` + `item.upload_new`.
  - Uploading a new version (`conflictPolicy: "new_version"` / `target_file_id IS NOT NULL`): `files:version:create` + `item.upload_version` (checked before probing `files` to prevent existence oracles).
  - Listing version history (`GET /api/files/:fileId/versions` / `GET /v1/oltp/files/:fileId/versions`): `files:versions:read` + `item.preview`.
  - Historical version download: `files:content:read` + `item.download` (or `item.preview`).
  - Out-of-scope API tokens receive `404` on `GET /api/upload-operations/:operationId` and file/version read endpoints to avoid existence oracles.
- **Per-version MIME type & binding check**:
  - `file_objects.mime_type` stores the immutable MIME type of each version so historical downloads never inherit a newer version's MIME type.
  - `POST /v1/oltp/internal/delivery/reauthorize` returns `pinnedVersionId` and `404 FILE_VERSION_NOT_FOUND` on missing historical versions; the Rust `files-data-plane-gateway` rejects any `pinnedVersionId` mismatch with `403 REAUTHZ_BINDING_MISMATCH`.
- **Completed replay privacy**:
  - Replaying `POST /api/files/upload-complete` on a completed operation returns `file: null` (alongside the immutable `operation.result`) if the file was later purged or moved outside the caller's live folder/token scope — never HTTP `500` or leaked live metadata.
