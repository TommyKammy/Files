/**
 * Idempotency Contract Registry (`C-07b` / Issue #63).
 *
 * Classifies every mutating (`POST`/`PUT`/`PATCH`/`DELETE`) route in
 * `ROUTE_CONCURRENCY_CONTRACTS` (all 102 routes, 1:1 parity verified by unit test).
 */

export type IdempotencyCategory =
  | 'idempotency_key_required'
  | 'domain_key_required'
  | 'idempotency_key_optional_or_unique'
  | 'cas_version_guarded'
  | 'state_transition_or_unique_guarded'
  | 'read_only_or_stateless_or_reconcile';

export type IdempotencyKeySource =
  | 'header'
  | 'body.idempotencyKey'
  | 'body.operationId'
  | 'body.submissionId';

export interface RouteIdempotencyContract {
  readonly category: IdempotencyCategory;
  readonly keyMechanism: string;
  readonly replayBehavior: string;
  readonly secretSafe?: boolean;
  readonly action?: string;
  readonly acceptedKeySources?: readonly IdempotencyKeySource[];
  readonly replayStatuses?: readonly number[];
}

const reqKey = (
  keyMechanism: string,
  replayBehavior: string,
  meta: {
    action: string;
    acceptedKeySources: readonly IdempotencyKeySource[];
    replayStatuses: readonly number[];
    secretSafe?: boolean;
  }
): RouteIdempotencyContract => ({
  category: 'idempotency_key_required',
  keyMechanism,
  replayBehavior,
  action: meta.action,
  acceptedKeySources: meta.acceptedKeySources,
  replayStatuses: meta.replayStatuses,
  ...(meta.secretSafe !== undefined ? { secretSafe: meta.secretSafe } : {}),
});

const domainKey = (
  keyMechanism: string,
  replayBehavior: string,
  acceptedKeySources?: readonly IdempotencyKeySource[]
): RouteIdempotencyContract => ({
  category: 'domain_key_required',
  keyMechanism,
  replayBehavior,
  ...(acceptedKeySources ? { acceptedKeySources } : {}),
});

const optOrUnique = (keyMechanism: string, replayBehavior: string): RouteIdempotencyContract => ({
  category: 'idempotency_key_optional_or_unique',
  keyMechanism,
  replayBehavior,
});

const casGuard = (keyMechanism: string, replayBehavior: string): RouteIdempotencyContract => ({
  category: 'cas_version_guarded',
  keyMechanism,
  replayBehavior,
});

const stateGuard = (keyMechanism: string, replayBehavior: string): RouteIdempotencyContract => ({
  category: 'state_transition_or_unique_guarded',
  keyMechanism,
  replayBehavior,
});

const stateless = (keyMechanism: string, replayBehavior: string): RouteIdempotencyContract => ({
  category: 'read_only_or_stateless_or_reconcile',
  keyMechanism,
  replayBehavior,
});

export const ROUTE_IDEMPOTENCY_CONTRACTS: ReadonlyMap<string, RouteIdempotencyContract> =
  new Map<string, RouteIdempotencyContract>([
    // --- Conditional upload initialization & completion ---
    [
      'POST /api/files/upload-init',
      optOrUnique(
        'upload_operations.operation_id (optional body.operationId)',
        'Returns existing upload operation/session on matching retry; rejects payload mismatch with 409.'
      ),
    ],
    [
      'POST /v1/oltp/sync/uploads/init',
      casGuard(
        'No client idempotency key; creates ephemeral sync_upload_sessions staging row pinned to expectedFileId/expectedVersion (deduplication enforced at commit)',
        'Repeated calls allocate a new staging session ID; duplicate version commits are rejected or reconciled at POST /v1/oltp/sync/uploads/:sessionId/commit.'
      ),
    ],
    [
      'PUT /api/files/upload-put/:sessionId',
      stateGuard(
        'sync_upload_sessions FOR UPDATE + chunk SHA-256 verification',
        'Identical chunk count/sizes/SHA-256 returns 200 idempotently; differing or partial content returns 409 UPLOAD_CONTENT_CONFLICT.'
      ),
    ],
    [
      'POST /api/files/upload-complete',
      stateGuard(
        'sync_upload_sessions + upload_operations state machine under hierarchy lock',
        'Completed session returns committed operation/version idempotently without creating duplicate versions.'
      ),
    ],
    [
      'PUT /v1/oltp/sync/uploads/:sessionId/chunks/:chunkIndex',
      stateGuard(
        'sync_upload_sessions FOR UPDATE + per-chunk SHA-256',
        'Identical chunk size/SHA-256 returns 200 idempotently; differing bytes return 409 CHUNK_CONFLICT.'
      ),
    ],
    [
      'POST /v1/oltp/sync/uploads/:sessionId/commit',
      stateGuard(
        'sync_upload_sessions + upload_operations state machine + pinned expected_version',
        'Already-committed session reconciles to existing finalized version without duplicate writes.'
      ),
    ],

    // --- Folders ---
    [
      'POST /api/folders',
      optOrUnique(
        'optional idempotencyKey in operation_idempotency + sibling name uniqueness',
        'Matching key replays created folder; duplicate active sibling name returns 409 NAME_CONFLICT.'
      ),
    ],
    [
      'PATCH /api/folders/:folderId',
      casGuard(
        'expectedVersion === folders.version',
        'Duplicate retry fails closed with 409 VERSION_CONFLICT without re-mutating.'
      ),
    ],
    [
      'POST /api/folders/:folderId/move',
      casGuard(
        'expectedVersion === folders.version (optional idempotencyKey)',
        'Matching idempotencyKey replays move; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /api/folders/:folderId',
      casGuard(
        'expectedVersion === folders.version',
        'Already-deleted folder returns 404 or 409 VERSION_CONFLICT without re-mutating.'
      ),
    ],
    [
      'DELETE /api/folders/:folderId/purge',
      optOrUnique(
        'optional operationId in purge_jobs',
        'Already-purged folder returns 404; matching operationId reconciles existing purge job.'
      ),
    ],
    [
      'POST /v1/oltp/folders',
      optOrUnique(
        'optional idempotencyKey in operation_idempotency + sibling name uniqueness',
        'Matching key replays created folder; duplicate active sibling name returns 409 NAME_CONFLICT.'
      ),
    ],
    [
      'POST /v1/oltp/folders/:id/move',
      casGuard(
        'expectedVersion === folders.version + optional idempotencyKey',
        'Matching idempotencyKey replays move; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /v1/oltp/folders/:folderId/purge',
      optOrUnique(
        'optional operationId in purge_jobs',
        'Already-purged folder returns 404; matching operationId reconciles existing purge job.'
      ),
    ],

    // --- Files, versions, delivery ---
    [
      'PATCH /api/files/:fileId',
      casGuard(
        'expectedVersion === files.version',
        'Stale retry fails closed with 409 VERSION_CONFLICT without re-mutating.'
      ),
    ],
    [
      'DELETE /api/files/:fileId',
      casGuard(
        'expectedVersion === files.version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'POST /api/files/:fileId/versions/:versionId/restore',
      casGuard(
        'expectedVersion / expectedCurrentVersionId against locked files row',
        'Stale retry fails closed with 409 VERSION_CONFLICT without creating duplicate restored version.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/versions/:versionId/restore',
      casGuard(
        'expectedVersion / expectedCurrentVersionId against locked files row',
        'Stale retry fails closed with 409 VERSION_CONFLICT without creating duplicate restored version.'
      ),
    ],
    [
      'POST /api/files/:fileId/versions/prune',
      stateGuard(
        'file FOR UPDATE + non-current version set',
        'Already-pruned versions are excluded from deletion and do not cause duplicate purge writes.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/versions/prune',
      stateGuard(
        'file FOR UPDATE + non-current version set',
        'Already-pruned versions are excluded from deletion and do not cause duplicate purge writes.'
      ),
    ],
    [
      'DELETE /v1/oltp/files/:fileId/purge',
      stateGuard(
        'file must have deleted_at IS NOT NULL under hierarchy lock',
        'Already-purged file returns 404 without duplicate tombstone writes.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/ai-classify',
      optOrUnique(
        'ai_classification_jobs UNIQUE (tenant_id, file_id, file_version)',
        'Existing classification job for the same file version prevents duplicate enqueueing.'
      ),
    ],
    [
      'PATCH /v1/oltp/files/:fileId/classification',
      casGuard(
        'expectedVersion === files.version',
        'Stale retry fails closed with 409 VERSION_CONFLICT without re-mutating.'
      ),
    ],
    [
      'POST /v1/oltp/files/:fileId/delivery-ticket',
      stateless(
        'stateless short-lived HMAC ticket issuance',
        'Each authorized call mints a bounded short-lived ticket with no persistent business mutation.'
      ),
    ],

    // --- Trash & recents ---
    [
      'POST /api/trash/restore-preview',
      stateless(
        'read-only transaction snapshot',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
    [
      'POST /v1/oltp/trash/restore-preview',
      stateless(
        'read-only transaction snapshot',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
    [
      'POST /api/trash/restore',
      stateGuard(
        'target must have deleted_at IS NOT NULL under hierarchy lock',
        'Prevents immediate duplicate restore while active. Does NOT guard delayed replay across intervening re-deletion (delete-generation binding tracked as follow-up).'
      ),
    ],
    [
      'POST /v1/oltp/trash/restore',
      stateGuard(
        'target must have deleted_at IS NOT NULL under hierarchy lock',
        'Prevents immediate duplicate restore while active. Does NOT guard delayed replay across intervening re-deletion (delete-generation binding tracked as follow-up).'
      ),
    ],
    [
      'POST /api/trash/bulk-purge',
      domainKey(
        'required body.operationId in purge_jobs UNIQUE (tenant_id, operation_id) (400 INVALID_REQUEST if omitted)',
        'Matching operationId replays existing purge job without duplicate deletion.',
        ['body.operationId']
      ),
    ],
    [
      'POST /v1/oltp/trash/bulk-purge',
      domainKey(
        'required body.operationId in purge_jobs UNIQUE (tenant_id, operation_id) (400 INVALID_REQUEST if omitted)',
        'Matching operationId replays existing purge job without duplicate deletion.',
        ['body.operationId']
      ),
    ],
    [
      'POST /api/recents/touch',
      stateless(
        'authenticated no-op stub returning 200',
        'Performs zero DB writes.'
      ),
    ],

    // --- Permissions & external share grants (Issue #63 PR 1/2 — 5 routes) ---
    [
      'POST /api/permissions',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: permission.grant_or_update)',
        'Sets Idempotency-Replayed: true with HTTP 201 when active row was originally created, or HTTP 200 when updated or deleted; body carries replayed: true and live-projected currentState (active | deleted); oracle-free 404 on unauthorized/deleted mismatched replay.',
        {
          action: 'permission.grant_or_update',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [201, 200],
        }
      ),
    ],
    [
      'PATCH /api/permissions/:permissionId',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: permission.update)',
        'Sets Idempotency-Replayed: true, HTTP 200, body carries replayed: true and live-projected currentState (active | deleted); oracle-free 404 on unauthorized/deleted mismatched replay.',
        {
          action: 'permission.update',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'DELETE /api/permissions/:permissionId',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: permission.revoke)',
        'Sets Idempotency-Replayed: true header only (body is { ok: true, id }), HTTP 200; hidden-404 denial audit preserved; live row + committed revoke fails closed with 409 IDEMPOTENCY_CONFLICT.',
        {
          action: 'permission.revoke',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'POST /api/share-grants/:grantId/revoke',
      reqKey(
        'Idempotency-Key header -> operation_idempotency (action: share_grant.revoke)',
        'Sets Idempotency-Replayed: true header only (body is { shareGrant } preferring live revokedAt), HTTP 200; 404 SHARE_GRANT_NOT_FOUND for unauthorized/deleted targets.',
        {
          action: 'share_grant.revoke',
          acceptedKeySources: ['header'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'POST /v1/oltp/governance/share-grants/:grantId/revoke',
      reqKey(
        'Idempotency-Key header -> operation_idempotency (action: share_grant.revoke)',
        'Sets Idempotency-Replayed: true header only (body is { shareGrant } preferring live revokedAt), HTTP 200; 404 SHARE_GRANT_NOT_FOUND for unauthorized/deleted targets.',
        {
          action: 'share_grant.revoke',
          acceptedKeySources: ['header'],
          replayStatuses: [200],
        }
      ),
    ],

    // --- Timeline & comments ---
    [
      'POST /api/items/:itemType/:itemId/timeline/comments',
      domainKey(
        'required body.submissionId -> timeline_submissions',
        'Replays existing comment submission without duplicate comment rows.',
        ['body.submissionId']
      ),
    ],
    [
      'POST /v1/oltp/timeline/comments',
      domainKey(
        'required body.submissionId -> timeline_submissions',
        'Replays existing comment submission without duplicate comment rows.',
        ['body.submissionId']
      ),
    ],
    [
      'PATCH /api/comments/:commentId',
      casGuard(
        'expectedVersion === timeline_entries.projection_version',
        'Stale retry fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /api/comments/:commentId',
      casGuard(
        'expectedVersion === timeline_entries.projection_version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'PATCH /v1/oltp/timeline/comments/:entryId',
      casGuard(
        'expectedVersion === timeline_entries.projection_version',
        'Stale retry fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /v1/oltp/timeline/comments/:entryId',
      casGuard(
        'expectedVersion === timeline_entries.projection_version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],

    // --- Notes & attachments (Issue #63 PR 2/2 enforces 2 attachment routes) ---
    [
      'POST /api/notes',
      optOrUnique(
        'optional idempotencyKey -> operation_idempotency (action: note.create)',
        'Matching key reauthorizes and replays existing note snapshot without duplicate rows.'
      ),
    ],
    [
      'POST /v1/oltp/notes',
      optOrUnique(
        'optional idempotencyKey -> operation_idempotency (action: note.create)',
        'Matching key reauthorizes and replays existing note snapshot without duplicate rows.'
      ),
    ],
    [
      'PUT /api/notes/:fileId',
      casGuard(
        'expectedVersion === note_documents.current_version_num (+ optional idempotencyKey)',
        'Matching idempotencyKey replays snapshot; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'PUT /v1/oltp/notes/:fileId',
      casGuard(
        'expectedVersion === note_documents.current_version_num (+ optional idempotencyKey)',
        'Matching idempotencyKey replays snapshot; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'POST /api/notes/:fileId/versions/:versionNum/restore',
      casGuard(
        'expectedVersion === note_documents.current_version_num (+ optional idempotencyKey)',
        'Matching idempotencyKey replays restored snapshot; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'POST /v1/oltp/notes/:fileId/versions/:versionNum/restore',
      casGuard(
        'expectedVersion === note_documents.current_version_num (+ optional idempotencyKey)',
        'Matching idempotencyKey replays restored snapshot; stale version fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /api/notes/:fileId',
      casGuard(
        'expectedVersion === note_documents.current_version_num',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'DELETE /v1/oltp/notes/:fileId',
      casGuard(
        'expectedVersion === note_documents.current_version_num',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'POST /api/notes/:fileId/attachments',
      reqKey(
        'Idempotency-Key header -> operation_idempotency (action: note.attachment.upload)',
        'Evaluates existing Notes authz first (403 + note.attachment_upload.denied for non-full/invisible notes; 404 NOTE_NOT_FOUND for nonexistent/deleted notes). Sets Idempotency-Replayed: true, HTTP 200, skips object-store putObject, re-projects live note_attachments row.',
        {
          action: 'note.attachment.upload',
          acceptedKeySources: ['header'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'POST /v1/oltp/notes/:fileId/attachments',
      reqKey(
        'Idempotency-Key header -> operation_idempotency (action: note.attachment.upload)',
        'Evaluates existing Notes authz first (403 + note.attachment_upload.denied for non-full/invisible notes; 404 NOTE_NOT_FOUND for nonexistent/deleted notes). Sets Idempotency-Replayed: true, HTTP 200, skips object-store putObject, re-projects live note_attachments row.',
        {
          action: 'note.attachment.upload',
          acceptedKeySources: ['header'],
          replayStatuses: [200],
        }
      ),
    ],

    // --- Folder AI policies & suggestions ---
    [
      'PUT /api/admin/folder-ai-policies/:folderId',
      casGuard(
        'expectedVersion === folder_ai_policies.policy_version (0 for create-only)',
        'Duplicate create (expectedVersion: 0) or stale update fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /api/admin/folder-ai-policies/:folderId',
      casGuard(
        'expectedVersion === folder_ai_policies.policy_version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'POST /api/admin/folder-ai-policies/:folderId/cancel-queued-jobs',
      stateGuard(
        'updates only status IN (queued, deferred_policy_unavailable)',
        'Prevents immediate duplicate cancellation when no new jobs exist. Does NOT guard delayed replay after newly queued jobs arrive (persistent operation key tracked as follow-up).'
      ),
    ],
    [
      'PUT /v1/oltp/governance/folder-ai-policies/:folderId',
      casGuard(
        'expectedVersion === folder_ai_policies.policy_version (0 for create-only)',
        'Duplicate create (expectedVersion: 0) or stale update fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /v1/oltp/governance/folder-ai-policies/:folderId',
      casGuard(
        'expectedVersion === folder_ai_policies.policy_version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'POST /v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs',
      stateGuard(
        'updates only status IN (queued, deferred_policy_unavailable)',
        'Prevents immediate duplicate cancellation when no new jobs exist. Does NOT guard delayed replay after newly queued jobs arrive (persistent operation key tracked as follow-up).'
      ),
    ],
    [
      'POST /v1/oltp/ai/suggestions/:suggestionId/decide',
      casGuard(
        'expectedVersion === files.version + suggestion.status === pending_review',
        'Already-decided suggestion fails closed with 409 without duplicate commit.'
      ),
    ],

    // --- Governance policies, workflows, approvals, legal holds, retention ---
    [
      'PATCH /v1/oltp/governance/tenant-policy',
      casGuard(
        'expectedVersion === tenant_policies.version',
        'Stale retry fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'POST /v1/oltp/governance/tenant-policy/external-share-expiry/preview',
      stateless(
        'read-only REPEATABLE READ snapshot returning SHA-256 impactDigest',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
    [
      'PATCH /v1/oltp/governance/tenant-policy/external-share-expiry',
      casGuard(
        'expectedVersion === tenant_policies.version + expectedImpactDigest',
        'Stale version or changed impact fails closed with 409.'
      ),
    ],
    [
      'POST /api/admin/external-share-expiry/preview',
      stateless(
        'read-only REPEATABLE READ snapshot returning SHA-256 impactDigest',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
    [
      'PATCH /api/admin/external-share-expiry',
      casGuard(
        'expectedVersion === tenant_policies.version + expectedImpactDigest',
        'Stale version or changed impact fails closed with 409.'
      ),
    ],
    [
      'PATCH /v1/oltp/governance/dlp-rules/:ruleId',
      casGuard(
        'expectedVersion === dlp_rules.version',
        'Stale retry fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'POST /api/governance/rules',
      stateGuard(
        'immutable primary key (tenant_id, rule_id, revision)',
        'Duplicate revision fails closed with 409 RULE_REVISION_EXISTS.'
      ),
    ],
    [
      'POST /v1/oltp/governance/rules',
      stateGuard(
        'immutable primary key (tenant_id, rule_id, revision)',
        'Duplicate revision fails closed with 409 RULE_REVISION_EXISTS.'
      ),
    ],
    [
      'POST /api/governance/workflows',
      stateGuard(
        'immutable primary key (tenant_id, definition_id, revision)',
        'Duplicate revision fails closed with 409 WORKFLOW_REVISION_EXISTS.'
      ),
    ],
    [
      'POST /v1/oltp/governance/workflows',
      stateGuard(
        'immutable primary key (tenant_id, definition_id, revision)',
        'Duplicate revision fails closed with 409 WORKFLOW_REVISION_EXISTS.'
      ),
    ],
    [
      'POST /api/governance/events',
      domainKey(
        'Idempotency-Key header or body.idempotencyKey (header takes precedence when both are supplied; does not 400 on mismatch) -> governance_operations.idempotency_key',
        'Replays existing governance operation without duplicate workflow runs.',
        ['header', 'body.idempotencyKey']
      ),
    ],
    [
      'POST /v1/oltp/governance/events',
      domainKey(
        'Idempotency-Key header or body.idempotencyKey (header takes precedence when both are supplied; does not 400 on mismatch) -> governance_operations.idempotency_key',
        'Replays existing governance operation without duplicate workflow runs.',
        ['header', 'body.idempotencyKey']
      ),
    ],
    [
      'POST /api/governance/operations/:operationId/cancel',
      stateGuard(
        'governance_operations FOR UPDATE (status === pending_approval)',
        'Already-canceled operation returns idempotently without re-mutating.'
      ),
    ],
    [
      'POST /v1/oltp/governance/operations/:operationId/cancel',
      stateGuard(
        'governance_operations FOR UPDATE (status === pending_approval)',
        'Already-canceled operation returns idempotently without re-mutating.'
      ),
    ],
    [
      'POST /api/governance/approvals/:requestId/decide',
      casGuard(
        'expectedTargetVersion === approval.target_version + operation.target_version',
        'Already-decided or stale approval fails closed with 409.'
      ),
    ],
    [
      'POST /v1/oltp/governance/approvals/:requestId/decide',
      casGuard(
        'expectedTargetVersion === approval.target_version + operation.target_version',
        'Already-decided or stale approval fails closed with 409.'
      ),
    ],
    [
      'POST /v1/oltp/governance/legal-holds',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: legal_hold.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, live-projected currentState (active | released | deleted).',
        {
          action: 'legal_hold.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'POST /v1/oltp/governance/legal-holds/:holdId/release',
      stateGuard(
        'legal_holds FOR UPDATE (status === active)',
        'Already-released legal hold returns 200 idempotently without duplicate audit/outbox.'
      ),
    ],
    [
      'POST /v1/oltp/governance/retention-policies',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: retention_policy.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, live-projected currentState (active | deleted).',
        {
          action: 'retention_policy.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
        }
      ),
    ],
    [
      'PATCH /v1/oltp/governance/retention-policies/:policyId',
      casGuard(
        'expectedVersion === retention_policies.policy_version',
        'Stale retry fails closed with 409 VERSION_CONFLICT.'
      ),
    ],
    [
      'DELETE /v1/oltp/governance/retention-policies/:policyId',
      casGuard(
        'expectedVersion === retention_policies.policy_version',
        'Stale or already-deleted retry fails closed without re-mutating.'
      ),
    ],
    [
      'POST /api/governance/version-retentions/backfill',
      stateless(
        'idempotent missing-snapshot backfill in transaction',
        'Inserts only missing version retention snapshots; safe to retry.'
      ),
    ],
    [
      'POST /v1/oltp/governance/version-retentions/backfill',
      stateless(
        'idempotent missing-snapshot backfill in transaction',
        'Inserts only missing version retention snapshots; safe to retry.'
      ),
    ],
    [
      'POST /v1/oltp/governance/trash-purge/run',
      stateless(
        'scheduled/manual batch purge reading live hold/retention state',
        'Already-purged items are skipped; safe to retry.'
      ),
    ],

    // --- API tokens & SCIM tokens (Issue #63 PR 2/2 enforces 4 creation routes) ---
    [
      'POST /api/api-tokens',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: api_token.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, token: null (plaintext secret never stored), live-projected currentState (active | revoked | expired | deleted).',
        {
          action: 'api_token.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
          secretSafe: true,
        }
      ),
    ],
    [
      'POST /v1/oltp/api-tokens',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: api_token.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, token: null (plaintext secret never stored), live-projected currentState (active | revoked | expired | deleted).',
        {
          action: 'api_token.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
          secretSafe: true,
        }
      ),
    ],
    [
      'POST /api/api-tokens/:tokenId/rotate',
      stateGuard(
        'api_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked/rotated token fails closed with 409 API_TOKEN_REVOKED (never re-issues secret).'
      ),
    ],
    [
      'POST /v1/oltp/api-tokens/:tokenId/rotate',
      stateGuard(
        'api_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked/rotated token fails closed with 409 API_TOKEN_REVOKED (never re-issues secret).'
      ),
    ],
    [
      'DELETE /api/api-tokens/:tokenId',
      stateGuard(
        'api_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token returns 200/409 without duplicate revocation writes.'
      ),
    ],
    [
      'DELETE /v1/oltp/api-tokens/:tokenId',
      stateGuard(
        'api_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token returns 200/409 without duplicate revocation writes.'
      ),
    ],
    [
      'POST /api/admin/scim-tokens',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: scim_token.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, token: null (plaintext secret never stored), live-projected currentState (active | revoked | deleted).',
        {
          action: 'scim_token.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
          secretSafe: true,
        }
      ),
    ],
    [
      'POST /v1/oltp/admin/scim-tokens',
      reqKey(
        'Idempotency-Key header or body.idempotencyKey -> operation_idempotency (action: scim_token.create)',
        'Sets Idempotency-Replayed: true, HTTP 200, token: null (plaintext secret never stored), live-projected currentState (active | revoked | deleted).',
        {
          action: 'scim_token.create',
          acceptedKeySources: ['header', 'body.idempotencyKey'],
          replayStatuses: [200],
          secretSafe: true,
        }
      ),
    ],
    [
      'POST /api/admin/scim-tokens/:tokenId/rotate',
      stateGuard(
        'scim_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token fails closed with 409 SCIM_TOKEN_ALREADY_REVOKED (never re-issues secret).'
      ),
    ],
    [
      'POST /v1/oltp/admin/scim-tokens/:tokenId/rotate',
      stateGuard(
        'scim_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token fails closed with 409 SCIM_TOKEN_ALREADY_REVOKED (never re-issues secret).'
      ),
    ],
    [
      'POST /api/admin/scim-tokens/:tokenId/revoke',
      stateGuard(
        'scim_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token returns 200 alreadyRevoked: true idempotently.'
      ),
    ],
    [
      'DELETE /v1/oltp/admin/scim-tokens/:tokenId',
      stateGuard(
        'scim_tokens FOR UPDATE (revoked_at IS NULL)',
        'Already-revoked token returns 200 alreadyRevoked: true idempotently.'
      ),
    ],

    // --- Storage, sync tickets, authz, audit, MCP, internal ---
    [
      'POST /v1/oltp/storage/stats/reconcile',
      stateless(
        'recompute tenant_storage_stats from live DB rows under advisory lock',
        'Idempotent convergence; safe to retry.'
      ),
    ],
    [
      'POST /v1/oltp/storage/gc/run',
      stateless(
        'leased two-phase GC reclaiming unreferenced CAS blobs',
        'Already-deleted blobs are skipped; safe to retry.'
      ),
    ],
    [
      'POST /api/sync/ws-ticket',
      stateless(
        'unimplemented stub returning 501 REALTIME_WS_UNSUPPORTED',
        'Performs zero DB writes.'
      ),
    ],
    [
      'POST /v1/oltp/authz/check',
      stateless(
        'read-only authorization check',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
    [
      'POST /v1/oltp/audit/viewer-token',
      stateless(
        'short-lived Retraced audit viewer token issuance',
        'Each authorized call issues a bounded viewer token with no persistent business mutation.'
      ),
    ],
    [
      'POST /v1/oltp/mcp/audit-and-verify',
      stateless(
        'read-only MCP freshness verification with per-request access audit',
        'Never mutates business data; audits each delivery verification.'
      ),
    ],
    [
      'POST /v1/oltp/internal/delivery/reauthorize',
      stateless(
        'read-only data-plane delivery reauthorization',
        'Safe to retry; performs zero DB mutations.'
      ),
    ],
  ]);
