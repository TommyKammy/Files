/**
 * Optimistic Concurrency & Precondition Contract Registry (`C-06d` / Issue #47).
 *
 * Classifies every mutating (`POST`/`PUT`/`PATCH`/`DELETE`) route in
 * `REQUEST_CONTRACTS` (all 102 routes) into one of the four Composable Core
 * Standard v1.0 categories and provides strict, fail-closed version parsers.
 */

export type ConcurrencyCategory =
  | 'version_required'
  | 'tx_latest_only'
  | 'create_or_append'
  | 'precondition_fixed';

export interface RouteConcurrencyContract {
  readonly category: ConcurrencyCategory;
  readonly versionField?: string;
  readonly versionSource?: 'body' | 'query_or_body' | 'conditional_body';
  readonly versionTarget?: string;
  readonly precondition: string;
}

const ver = (
  versionField: string,
  versionSource: 'body' | 'query_or_body' | 'conditional_body',
  versionTarget: string,
  precondition: string
): RouteConcurrencyContract => ({
  category: 'version_required',
  versionField,
  versionSource,
  versionTarget,
  precondition,
});

const txLatest = (precondition: string): RouteConcurrencyContract => ({
  category: 'tx_latest_only',
  precondition,
});

const createOrAppend = (precondition: string): RouteConcurrencyContract => ({
  category: 'create_or_append',
  precondition,
});

const fixed = (precondition: string): RouteConcurrencyContract => ({
  category: 'precondition_fixed',
  precondition,
});

export const ROUTE_CONCURRENCY_CONTRACTS: ReadonlyMap<string, RouteConcurrencyContract> =
  new Map<string, RouteConcurrencyContract>([
    // --- Conditional upload initialization (new files omit version; updates require it) ---
    [
      'POST /api/files/upload-init',
      ver(
        'expectedBaseVersionId',
        'conditional_body',
        'files.current_version_id',
        'New file upload (fail/rename without targetFileId) omits version; new_version/overwrite or targetFileId requires expectedBaseVersionId matching live current_version_id.'
      ),
    ],
    [
      'POST /v1/oltp/sync/uploads/init',
      ver(
        'expectedFileId + expectedVersion',
        'conditional_body',
        'files.id / files.version',
        'New file creation omits both expectedFileId and expectedVersion; updating an existing file requires both expectedFileId and expectedVersion (400 EXPECTED_VERSION_REQUIRED if only one is provided). If an active file already exists at (folderId, relativePath) and the pair is omitted or mismatches, returns 409 conflict with current fileId and currentVersion.'
      ),
    ],

    // --- Folders ---
    [
      'POST /api/folders',
      createOrAppend('Creates a new folder row; sibling name uniqueness enforced in DB transaction.'),
    ],
    [
      'PATCH /api/folders/:folderId',
      ver(
        'expectedVersion',
        'body',
        'folders.version',
        'Requires integer expectedVersion >= 1 matching locked active folders.version.'
      ),
    ],
    [
      'POST /api/folders/:folderId/move',
      ver(
        'expectedVersion',
        'body',
        'folders.version',
        'Requires integer expectedVersion >= 1 matching locked active source folders.version.'
      ),
    ],
    [
      'DELETE /api/folders/:folderId',
      ver(
        'expectedVersion',
        'query_or_body',
        'folders.version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked active folders.version.'
      ),
    ],
    [
      'DELETE /api/folders/:folderId/purge',
      fixed('Folder must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock.'),
    ],
    [
      'POST /v1/oltp/folders',
      createOrAppend('Creates a new folder row (idempotent via idempotencyKey); sibling name uniqueness enforced in DB transaction.'),
    ],
    [
      'POST /v1/oltp/folders/:id/move',
      ver(
        'expectedVersion',
        'body',
        'folders.version',
        'Requires integer expectedVersion >= 1 matching locked active source folders.version.'
      ),
    ],
    [
      'DELETE /v1/oltp/folders/:folderId/purge',
      fixed('Folder must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock.'),
    ],

    // --- Files, uploads, versions, delivery ---
    [
      'PUT /api/files/upload-put/:sessionId',
      fixed('Upload session exists in tenant, belongs to caller, is pending, and is not expired (locked FOR UPDATE in tx). First-attempt SHA-256 mismatch returns 422 FILE_HASH_MISMATCH and aborts the session; once complete chunks are recorded, retrying with identical chunk count, sizes, and per-chunk SHA-256 returns 200 idempotently without re-mutating, while different or partial chunk content returns 409 UPLOAD_CONTENT_CONFLICT (even if expectedSha256 was set at init) without deleting adopted chunks.'),
    ],
    [
      'POST /api/files/upload-complete',
      fixed('Upload session is ready, SHA-256 matches verified object, and pinned expected_base_version_id matches live files.current_version_id under hierarchy lock.'),
    ],
    [
      'PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex',
      fixed('Sync upload session is active, owned by caller, not expired, and chunkIndex is within chunkCount (locked FOR UPDATE in tx). Retrying an already-uploaded chunk with identical size and SHA-256 returns 200 idempotently without re-mutating; different content returns 409 CHUNK_CONFLICT.'),
    ],
    [
      'POST /v1/oltp/sync/uploads/:sessionId/commit',
      fixed('Sync upload session is active, all chunks present, SHA-256 matches, and pinned expected_version matches live files.version (locked in tx).'),
    ],
    [
      'PATCH /api/files/:fileId',
      ver(
        'expectedVersion',
        'body',
        'files.version',
        'Requires integer expectedVersion >= 1 matching locked active files.version.'
      ),
    ],
    [
      'DELETE /api/files/:fileId',
      ver(
        'expectedVersion',
        'query_or_body',
        'files.version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked active files.version.'
      ),
    ],
    [
      'POST /api/files/:fileId/versions/:versionId/restore',
      ver(
        'expectedVersion | expectedCurrentVersionId',
        'body',
        'files.version / files.current_version_id',
        'Requires expectedVersion (integer >= 1) and/or expectedCurrentVersionId matching locked active file row.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/versions/:versionId/restore',
      ver(
        'expectedVersion | expectedCurrentVersionId',
        'body',
        'files.version / files.current_version_id',
        'Requires expectedVersion (integer >= 1) and/or expectedCurrentVersionId matching locked active file row.'
      ),
    ],
    [
      'POST /api/files/:fileId/versions/prune',
      fixed('Target versions must be non-current and unblocked by legal hold or retention snapshot under file FOR UPDATE lock.'),
    ],
    [
      'POST /v1/oltp/files/:fileId/versions/prune',
      fixed('Target versions must be non-current and unblocked by legal hold or retention snapshot under file FOR UPDATE lock.'),
    ],
    [
      'DELETE /v1/oltp/files/:fileId/purge',
      fixed('File must be soft-deleted (deleted_at IS NOT NULL) and unblocked by legal hold or retention policy under hierarchy lock.'),
    ],
    [
      'POST /v1/oltp/files/:fileId/ai-classify',
      txLatest('Automated AI classification re-reads live file row and effective folder AI policy inside transaction.'),
    ],
    [
      'PATCH /v1/oltp/files/:fileId/classification',
      ver(
        'expectedVersion',
        'body',
        'files.version',
        'Requires positive integer expectedVersion matching locked active files.version.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/delivery-ticket',
      createOrAppend('Issues a short-lived signed delivery ticket for the currently authorized file/version.'),
    ],

    // --- Trash & recents ---
    [
      'POST /api/trash/restore-preview',
      txLatest('Read-only restore preview evaluated against current DB state in transaction.'),
    ],
    [
      'POST /v1/oltp/trash/restore-preview',
      txLatest('Read-only restore preview evaluated against current DB state in transaction.'),
    ],
    [
      'POST /api/trash/restore',
      fixed('Target must be soft-deleted (deleted_at IS NOT NULL); conflictStrategy and destination resolved atomically under hierarchy lock.'),
    ],
    [
      'POST /v1/oltp/trash/restore',
      fixed('Target must be soft-deleted (deleted_at IS NOT NULL); conflictStrategy and destination resolved atomically under hierarchy lock.'),
    ],
    [
      'POST /api/trash/bulk-purge',
      fixed('Targets must be soft-deleted and unblocked by legal hold or retention policy under hierarchy lock.'),
    ],
    [
      'POST /v1/oltp/trash/bulk-purge',
      fixed('Targets must be soft-deleted and unblocked by legal hold or retention policy under hierarchy lock.'),
    ],
    [
      'POST /api/recents/touch',
      createOrAppend('Authenticated UI no-op stub returning 200 (no DB writes).'),
    ],

    // --- Permissions ---
    [
      'POST /api/permissions',
      ver(
        'expectedPermissionId + expectedVersion',
        'conditional_body',
        'permissions.id / permissions.version',
        'New grant omits expectedPermissionId/expectedVersion (or passes expectedVersion: 0) and creates v1; updating an existing permission role requires both expectedPermissionId matching locked permissions.id AND integer expectedVersion >= 1 matching locked permissions.version (prevents delete+re-grant ABA; bumps authz_epoch).'
      ),
    ],
    [
      'PATCH /api/permissions/:permissionId',
      ver(
        'expectedVersion',
        'body',
        'permissions.version',
        'Requires integer expectedVersion >= 1 matching locked permissions.version with active caller share-management authority and external share expiry policy validation (bumps authz_epoch).'
      ),
    ],
    [
      'DELETE /api/permissions/:permissionId',
      ver(
        'expectedVersion',
        'query_or_body',
        'permissions.version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked permissions.version with active caller share-management authority (bumps authz_epoch).'
      ),
    ],

    // --- Timeline & comments ---
    [
      'POST /api/items/:itemType/:itemId/timeline/comments',
      createOrAppend('Appends a new comment with persistent idempotency key (submissionId).'),
    ],
    [
      'POST /v1/oltp/timeline/comments',
      createOrAppend('Appends a new comment with persistent idempotency key (submissionId).'),
    ],
    [
      'PATCH /api/comments/:commentId',
      ver(
        'expectedVersion',
        'body',
        'timeline_entries.projection_version',
        'Requires integer expectedVersion >= 1 matching locked visible comment projection_version.'
      ),
    ],
    [
      'DELETE /api/comments/:commentId',
      ver(
        'expectedVersion',
        'query_or_body',
        'timeline_entries.projection_version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked visible comment projection_version.'
      ),
    ],
    [
      'PATCH /v1/oltp/timeline/comments/:entryId',
      ver(
        'expectedVersion',
        'body',
        'timeline_entries.projection_version',
        'Requires integer expectedVersion >= 1 matching locked visible comment projection_version.'
      ),
    ],
    [
      'DELETE /v1/oltp/timeline/comments/:entryId',
      ver(
        'expectedVersion',
        'query_or_body',
        'timeline_entries.projection_version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked visible comment projection_version.'
      ),
    ],

    // --- Notes & attachments ---
    [
      'POST /api/notes',
      createOrAppend('Creates a new native note (idempotent via idempotencyKey).'),
    ],
    [
      'POST /v1/oltp/notes',
      createOrAppend('Creates a new native note (idempotent via idempotencyKey).'),
    ],
    [
      'PUT /api/notes/:fileId',
      ver(
        'expectedVersion',
        'body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'PUT /v1/oltp/notes/:fileId',
      ver(
        'expectedVersion',
        'body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'POST /api/notes/:fileId/versions/:versionNum/restore',
      ver(
        'expectedVersion',
        'body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'POST /v1/oltp/notes/:fileId/versions/:versionNum/restore',
      ver(
        'expectedVersion',
        'body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'DELETE /api/notes/:fileId',
      ver(
        'expectedVersion',
        'query_or_body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'DELETE /v1/oltp/notes/:fileId',
      ver(
        'expectedVersion',
        'query_or_body',
        'note_documents.current_version_num',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked note_documents.current_version_num.'
      ),
    ],
    [
      'POST /api/notes/:fileId/attachments',
      createOrAppend('Appends an immutable content-addressed image attachment to an active note.'),
    ],
    [
      'POST /v1/oltp/notes/:fileId/attachments',
      createOrAppend('Appends an immutable content-addressed image attachment to an active note.'),
    ],

    // --- Folder AI policies & suggestions ---
    [
      'PUT /api/admin/folder-ai-policies/:folderId',
      ver(
        'expectedVersion',
        'body',
        'folder_ai_policies.policy_version',
        'Requires non-negative integer expectedVersion: 0 requires no existing policy (create-only); >= 1 must match locked policy_version.'
      ),
    ],
    [
      'DELETE /api/admin/folder-ai-policies/:folderId',
      ver(
        'expectedVersion',
        'query_or_body',
        'folder_ai_policies.policy_version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked policy_version.'
      ),
    ],
    [
      'POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs',
      fixed('Updates only ai_classification_jobs rows with status IN (queued, deferred_policy_unavailable) inside transaction.'),
    ],
    [
      'PUT /v1/oltp/governance/folder-ai-policies/:folderId',
      ver(
        'expectedVersion',
        'body',
        'folder_ai_policies.policy_version',
        'Requires non-negative integer expectedVersion: 0 requires no existing policy (create-only); >= 1 must match locked policy_version.'
      ),
    ],
    [
      'DELETE /v1/oltp/governance/folder-ai-policies/:folderId',
      ver(
        'expectedVersion',
        'query_or_body',
        'folder_ai_policies.policy_version',
        'Requires integer expectedVersion >= 1 (query or JSON body) matching locked policy_version.'
      ),
    ],
    [
      'POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs',
      fixed('Updates only ai_classification_jobs rows with status IN (queued, deferred_policy_unavailable) inside transaction.'),
    ],
    [
      'POST /v1/oltp/ai/suggestions/:suggestionId/decide',
      ver(
        'expectedVersion',
        'body',
        'files.version',
        'Requires positive integer expectedVersion matching locked files.version AND suggestion.file_version; suggestion must still be pending_review.'
      ),
    ],

    // --- Governance policies, workflows, approvals ---
    [
      'PATCH /v1/oltp/governance/tenant-policy',
      ver(
        'expectedVersion',
        'body',
        'tenant_policies.version',
        'Requires positive integer expectedVersion matching locked tenant_policies.version; stripped before AccessKit field enforcement.'
      ),
    ],
    [
      'POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview',
      txLatest('Read-only impact preview computed inside a single REPEATABLE READ tenant transaction snapshot returning paginated inventory and SHA-256 impactDigest.'),
    ],
    [
      'PATCH /v1/oltp/governance/tenant-policy/external-share-expiry',
      ver(
        'expectedVersion',
        'body',
        'tenant_policies.version',
        'Requires positive integer expectedVersion matching locked tenant_policies.version (and expectedImpactDigest from preview when existing external shares will be mutated; 409 IMPACT_CHANGED on mismatch) under oltp_folder_hierarchy -> users -> tenants -> tenant_policies lock order.'
      ),
    ],
    [
      'POST /v1/oltp/governance/share-grants/:grantId/revoke',
      fixed("External partner share grant (scope = 'external_partner') must have revoked_at IS NULL under oltp_folder_hierarchy -> users -> tenants -> file_share_grants FOR UPDATE lock; already-revoked returns 409 SHARE_GRANT_ALREADY_REVOKED."),
    ],
    [
      'POST /api/admin/external-share-expiry/preview',
      txLatest('Read-only impact preview computed inside a single REPEATABLE READ tenant transaction snapshot returning paginated inventory and SHA-256 impactDigest.'),
    ],
    [
      'PATCH /api/admin/external-share-expiry',
      ver(
        'expectedVersion',
        'body',
        'tenant_policies.version',
        'Requires positive integer expectedVersion matching locked tenant_policies.version (and expectedImpactDigest from preview when existing external shares will be mutated; 409 IMPACT_CHANGED on mismatch) under oltp_folder_hierarchy -> users -> tenants -> tenant_policies lock order.'
      ),
    ],
    [
      'POST /api/share-grants/:grantId/revoke',
      fixed("External partner share grant (scope = 'external_partner') must have revoked_at IS NULL under oltp_folder_hierarchy -> users -> tenants -> file_share_grants FOR UPDATE lock; already-revoked returns 409 SHARE_GRANT_ALREADY_REVOKED."),
    ],
    [
      'PATCH /v1/oltp/governance/dlp-rules/:ruleId',
      ver(
        'expectedVersion',
        'body',
        'dlp_rules.version',
        'Requires positive integer expectedVersion matching locked dlp_rules.version; stripped before AccessKit field enforcement.'
      ),
    ],
    [
      'POST /api/governance/rules',
      createOrAppend('Publishes a new immutable governance rule revision.'),
    ],
    [
      'POST /v1/oltp/governance/rules',
      createOrAppend('Publishes a new immutable governance rule revision.'),
    ],
    [
      'POST /api/governance/workflows',
      createOrAppend('Publishes a new immutable governance workflow revision.'),
    ],
    [
      'POST /v1/oltp/governance/workflows',
      createOrAppend('Publishes a new immutable governance workflow revision.'),
    ],
    [
      'POST /api/governance/events',
      createOrAppend('Starts an idempotent governance operation and pins live target_version under FOR UPDATE lock.'),
    ],
    [
      'POST /v1/oltp/governance/events',
      createOrAppend('Starts an idempotent governance operation and pins live target_version under FOR UPDATE lock.'),
    ],
    [
      'POST /api/governance/operations/:operationId/cancel',
      fixed('Operation must be in pending_approval status under FOR UPDATE lock; already-canceled returns idempotently without re-mutating.'),
    ],
    [
      'POST /v1/oltp/governance/operations/:operationId/cancel',
      fixed('Operation must be in pending_approval status under FOR UPDATE lock; already-canceled returns idempotently without re-mutating.'),
    ],
    [
      'POST /api/governance/approvals/:requestId/decide',
      ver(
        'expectedTargetVersion',
        'body',
        'governance_approval_requests.target_version',
        'Requires positive integer expectedTargetVersion matching locked approval.target_version and operation.target_version; approved commit verifies live files.version is unchanged.'
      ),
    ],
    [
      'POST /v1/oltp/governance/approvals/:requestId/decide',
      ver(
        'expectedTargetVersion',
        'body',
        'governance_approval_requests.target_version',
        'Requires positive integer expectedTargetVersion matching locked approval.target_version and operation.target_version; approved commit verifies live files.version is unchanged.'
      ),
    ],
    [
      'POST /v1/oltp/governance/legal-holds',
      createOrAppend('Creates a new active legal hold record.'),
    ],
    [
      'POST /v1/oltp/governance/legal-holds/:holdId/release',
      fixed('Legal hold must have status=active under FOR UPDATE lock; already-released returns idempotently without re-mutating.'),
    ],
    [
      'POST /v1/oltp/governance/retention-policies',
      createOrAppend('Creates a new retention policy record.'),
    ],
    [
      'PATCH /v1/oltp/governance/retention-policies/:policyId',
      ver(
        'expectedVersion',
        'body',
        'retention_policies.policy_version',
        'Requires positive integer expectedVersion matching locked retention_policies.policy_version.'
      ),
    ],
    [
      'DELETE /v1/oltp/governance/retention-policies/:policyId',
      ver(
        'expectedVersion',
        'query_or_body',
        'retention_policies.policy_version',
        'Requires positive integer expectedVersion (query or JSON body) matching locked retention_policies.policy_version.'
      ),
    ],
    [
      'POST /api/governance/version-retentions/backfill',
      txLatest('Automated backfill reads live retention policies and creates missing version retention snapshots in transaction.'),
    ],
    [
      'POST /v1/oltp/governance/version-retentions/backfill',
      txLatest('Automated backfill reads live retention policies and creates missing version retention snapshots in transaction.'),
    ],
    [
      'POST /v1/oltp/governance/trash-purge/run',
      txLatest('Scheduled trash purge reads live retention policies, legal holds, and soft-delete timestamps in transaction.'),
    ],

    // --- API tokens & SCIM tokens ---
    [
      'POST /api/api-tokens',
      createOrAppend('Creates a new API token.'),
    ],
    [
      'POST /v1/oltp/api-tokens',
      createOrAppend('Creates a new API token.'),
    ],
    [
      'POST /api/api-tokens/:tokenId/rotate',
      fixed('API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'POST /v1/oltp/api-tokens/:tokenId/rotate',
      fixed('API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'DELETE /api/api-tokens/:tokenId',
      fixed('API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'DELETE /v1/oltp/api-tokens/:tokenId',
      fixed('API token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'POST /api/admin/scim-tokens',
      createOrAppend('Creates a new SCIM bearer token.'),
    ],
    [
      'POST /v1/oltp/admin/scim-tokens',
      createOrAppend('Creates a new SCIM bearer token.'),
    ],
    [
      'POST /api/admin/scim-tokens/:tokenId/rotate',
      fixed('SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'POST /v1/oltp/admin/scim-tokens/:tokenId/rotate',
      fixed('SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'POST /api/admin/scim-tokens/:tokenId/revoke',
      fixed('SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],
    [
      'DELETE /v1/oltp/admin/scim-tokens/:tokenId',
      fixed('SCIM token must exist and not be revoked (revoked_at IS NULL) under FOR UPDATE lock.'),
    ],

    // --- Storage, sync tickets, authz, audit, MCP, internal ---
    [
      'POST /v1/oltp/storage/stats/reconcile',
      txLatest('Recomputes tenant storage stats from live committed DB rows inside transaction.'),
    ],
    [
      'POST /v1/oltp/storage/gc/run',
      txLatest('Reclaims unreferenced CAS blobs after verifying live DB references inside transaction.'),
    ],
    [
      'POST /api/sync/ws-ticket',
      createOrAppend('Unimplemented WebSocket ticket stub returning 501 REALTIME_WS_UNSUPPORTED (no DB writes).'),
    ],
    [
      'POST /v1/oltp/authz/check',
      txLatest('Read-only authorization check evaluated against live DB state inside transaction.'),
    ],
    [
      'POST /v1/oltp/audit/viewer-token',
      createOrAppend('Issues a short-lived Retraced audit viewer token.'),
    ],
    [
      'POST /v1/oltp/mcp/audit-and-verify',
      txLatest('Read-only MCP delivery verification evaluated against live authz epoch and version IDs inside transaction.'),
    ],
    [
      'POST /v1/oltp/internal/delivery/reauthorize',
      txLatest('Read-only data-plane delivery reauthorization evaluated against live DB state inside transaction.'),
    ],
  ]);

// ---------------------------------------------------------------------------
// Strict Required-Version Parsers (fail-closed)
// ---------------------------------------------------------------------------

export type ParsedRequiredVersion<T> =
  | { readonly ok: true; readonly value: T }
  | {
      readonly ok: false;
      readonly code: 'EXPECTED_VERSION_REQUIRED' | 'INVALID_REQUEST';
      readonly message: string;
    };

function parseIntVersion(
  raw: unknown,
  fieldName: string,
  minValue: 0 | 1
): ParsedRequiredVersion<number> {
  if (raw === undefined || raw === null || raw === '') {
    return {
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
      message: `${fieldName} is required`,
    };
  }
  const re = minValue === 0 ? /^(?:0|[1-9][0-9]*)$/ : /^[1-9][0-9]*$/;
  const num =
    typeof raw === 'number'
      ? raw
      : typeof raw === 'string' && re.test(raw.trim())
        ? Number.parseInt(raw.trim(), 10)
        : Number.NaN;
  if (!Number.isSafeInteger(num) || num < minValue) {
    return {
      ok: false,
      code: 'INVALID_REQUEST',
      message: `${fieldName} must be an integer >= ${minValue}`,
    };
  }
  return { ok: true, value: num };
}

export function parseRequiredExpectedVersion(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedRequiredVersion<number> {
  return parseIntVersion(raw, fieldName, 1);
}

export function parseRequiredNonNegativeExpectedVersion(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedRequiredVersion<number> {
  return parseIntVersion(raw, fieldName, 0);
}

export function parseRequiredExpectedVersionString(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedRequiredVersion<string> {
  const parsed = parseIntVersion(raw, fieldName, 1);
  if (!parsed.ok) return parsed;
  return { ok: true, value: String(parsed.value) };
}

export function parseRequiredExpectedTargetVersion(
  raw: unknown
): ParsedRequiredVersion<string> {
  return parseRequiredExpectedVersionString(raw, 'expectedTargetVersion');
}

export function parseRequiredExpectedVersionFromQueryOrBody(
  queryValue: string | undefined,
  bodyValue: unknown,
  fieldName = 'expectedVersion'
): ParsedRequiredVersion<number> {
  const hasQuery = queryValue !== undefined && queryValue !== '';
  const hasBody = bodyValue !== undefined && bodyValue !== null && bodyValue !== '';
  if (!hasQuery && !hasBody) {
    return {
      ok: false,
      code: 'EXPECTED_VERSION_REQUIRED',
      message: `${fieldName} is required`,
    };
  }
  if (hasQuery && hasBody) {
    const pq = parseIntVersion(queryValue, fieldName, 1);
    if (!pq.ok) return pq;
    const pb = parseIntVersion(bodyValue, fieldName, 1);
    if (!pb.ok) return pb;
    if (pq.value !== pb.value) {
      return {
        ok: false,
        code: 'INVALID_REQUEST',
        message: `Conflicting ${fieldName} values in query and body`,
      };
    }
    return pq;
  }
  return parseIntVersion(hasQuery ? queryValue : bodyValue, fieldName, 1);
}

export function parseRequiredExpectedVersionStringFromQueryOrBody(
  queryValue: string | undefined,
  bodyValue: unknown,
  fieldName = 'expectedVersion'
): ParsedRequiredVersion<string> {
  const parsed = parseRequiredExpectedVersionFromQueryOrBody(queryValue, bodyValue, fieldName);
  if (!parsed.ok) return parsed;
  return { ok: true, value: String(parsed.value) };
}

// ---------------------------------------------------------------------------
// Optional-when-absent syntax parsers (used by HTTP handlers that defer
// `EXPECTED_VERSION_REQUIRED` until AFTER authz / existence checks)
// ---------------------------------------------------------------------------

export type ParsedOptionalVersion<T> =
  | { readonly ok: true; readonly value: T | undefined }
  | {
      readonly ok: false;
      readonly code: 'INVALID_REQUEST';
      readonly message: string;
    };

export function parseOptionalExpectedVersion(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedOptionalVersion<number> {
  const parsed = parseRequiredExpectedVersion(raw, fieldName);
  if (parsed.ok) return parsed;
  if (parsed.code === 'EXPECTED_VERSION_REQUIRED') return { ok: true, value: undefined };
  return { ok: false, code: 'INVALID_REQUEST', message: parsed.message };
}

export function parseOptionalNonNegativeExpectedVersion(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedOptionalVersion<number> {
  const parsed = parseRequiredNonNegativeExpectedVersion(raw, fieldName);
  if (parsed.ok) return parsed;
  if (parsed.code === 'EXPECTED_VERSION_REQUIRED') return { ok: true, value: undefined };
  return { ok: false, code: 'INVALID_REQUEST', message: parsed.message };
}

export function parseOptionalExpectedVersionString(
  raw: unknown,
  fieldName = 'expectedVersion'
): ParsedOptionalVersion<string> {
  const parsed = parseRequiredExpectedVersionString(raw, fieldName);
  if (parsed.ok) return parsed;
  if (parsed.code === 'EXPECTED_VERSION_REQUIRED') return { ok: true, value: undefined };
  return { ok: false, code: 'INVALID_REQUEST', message: parsed.message };
}

export function parseOptionalExpectedTargetVersion(
  raw: unknown
): ParsedOptionalVersion<string> {
  return parseOptionalExpectedVersionString(raw, 'expectedTargetVersion');
}

export function parseOptionalExpectedVersionFromQueryOrBody(
  queryValue: string | undefined,
  bodyValue: unknown,
  fieldName = 'expectedVersion'
): ParsedOptionalVersion<number> {
  const parsed = parseRequiredExpectedVersionFromQueryOrBody(queryValue, bodyValue, fieldName);
  if (parsed.ok) return parsed;
  if (parsed.code === 'EXPECTED_VERSION_REQUIRED') return { ok: true, value: undefined };
  return { ok: false, code: 'INVALID_REQUEST', message: parsed.message };
}

export function parseOptionalExpectedVersionStringFromQueryOrBody(
  queryValue: string | undefined,
  bodyValue: unknown,
  fieldName = 'expectedVersion'
): ParsedOptionalVersion<string> {
  const parsed = parseRequiredExpectedVersionStringFromQueryOrBody(
    queryValue,
    bodyValue,
    fieldName
  );
  if (parsed.ok) return parsed;
  if (parsed.code === 'EXPECTED_VERSION_REQUIRED') return { ok: true, value: undefined };
  return { ok: false, code: 'INVALID_REQUEST', message: parsed.message };
}
