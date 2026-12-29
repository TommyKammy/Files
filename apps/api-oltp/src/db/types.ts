import type { Generated, Insertable, Selectable, Updateable } from 'kysely';
import type {
  ClassificationLabel,
  ResourceRole,
  UserRole,
  UserType,
} from '../domain/capabilities.js';

export type OutboxStatus = 'pending' | 'processing' | 'delivered' | 'dead_letter';
export type UploadState = 'pending' | 'active' | 'failed';
export type AuditStatus = 'allowed' | 'blocked' | 'failed';
export type ExternalShareExpiryMode = 'required' | 'optional' | 'disabled';

export interface TenantsTable {
  id: string;
  name: string;
  slug: string;
  storage_quota_bytes: Generated<string>;
  authz_epoch: Generated<string>;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface TenantPoliciesTable {
  tenant_id: string;
  advanced_roles_enabled: Generated<boolean>;
  enforce_company_only_links: Generated<boolean>;
  require_watermark_confidential: Generated<boolean>;
  max_link_expiration_days: Generated<number>;
  trash_retention_days: Generated<number>;
  cas_gc_grace_seconds: Generated<number>;
  external_share_expiry_mode: Generated<ExternalShareExpiryMode>;
  external_share_max_expiry_days: Generated<number | null>;
  version: Generated<string>;
  siem_hmac_key_encrypted: string | null;
  ai_classification_mode: Generated<'disabled' | 'metadata_only' | 'content_excerpt'>;
  ai_allow_internal_external_cloud: Generated<boolean>;
  ai_allow_public_external_cloud: Generated<boolean>;
  ai_auto_apply_threshold: Generated<number | null>;
  ai_approved_external_regions: Generated<string[]>;
  ai_max_concurrent_requests: Generated<number>;
  ai_daily_request_budget: Generated<number>;
  sso_require_login: Generated<boolean>;
  sso_allowed_domains: Generated<string[]>;
  updated_by: string | null;
  updated_at: Generated<Date>;
}

export interface UsersTable {
  id: string;
  tenant_id: string;
  idp_issuer: string | null;
  external_idp_id: string | null;
  email: string;
  display_name: string;
  given_name: string | null;
  family_name: string | null;
  department: string | null;
  role: Generated<UserRole>;
  user_type: Generated<UserType>;
  status: Generated<'active' | 'suspended'>;
  permission_epoch: Generated<string>;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface GroupsTable {
  id: string;
  tenant_id: string;
  external_idp_id: string | null;
  name: string;
  created_at: Generated<Date>;
}

export interface GroupMembersTable {
  tenant_id: string;
  group_id: string;
  user_id: string;
  created_at: Generated<Date>;
}

export interface FoldersTable {
  id: string;
  tenant_id: string;
  parent_id: string | null;
  name: string;
  depth: number;
  version: Generated<string>;
  ai_policy_generation: Generated<string>;
  is_pinned: Generated<boolean>;
  classification: Generated<ClassificationLabel>;
  created_by: string;
  deleted_at: Date | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface FolderClosuresTable {
  tenant_id: string;
  ancestor_id: string;
  descendant_id: string;
  depth: number;
}

export interface FilesTable {
  id: string;
  tenant_id: string;
  folder_id: string | null;
  name: string;
  extension: string | null;
  mime_type: string;
  size_bytes: Generated<string>;
  upload_state: Generated<UploadState>;
  classification: Generated<ClassificationLabel>;
  current_version_id: string | null;
  version: Generated<string>;
  created_by: string;
  updated_by: string;
  deleted_at: Date | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface PermissionsTable {
  id: string;
  tenant_id: string;
  target_type: 'folder' | 'file';
  target_id: string;
  grantee_type: 'user' | 'group';
  grantee_id: string;
  role: ResourceRole;
  version: Generated<string>;
  expires_at: Date | null;
  reactivated_at: Generated<Date | null>;
  granted_by: string;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface AuditLogsTable {
  id: string;
  tenant_id: string;
  operation_id: string | null;
  actor_id: string | null;
  actor_email: string | null;
  actor_ip: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  status: Generated<AuditStatus>;
  metadata_json: Generated<Record<string, unknown>>;
  scope_snapshot_json: Generated<Record<string, unknown>>;
  correlation_id: string | null;
  created_at: Generated<Date>;
}

export interface OutboxEventsTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  event_type: string;
  sink: string;
  payload_json: Record<string, unknown>;
  status: Generated<OutboxStatus>;
  attempts: Generated<number>;
  max_attempts: Generated<number>;
  lease_token: string | null;
  lease_expires_at: Date | null;
  available_at: Generated<Date>;
  last_error: string | null;
  scope_snapshot_json: Generated<Record<string, unknown>>;
  delivered_ref: string | null;
  created_at: Generated<Date>;
  delivered_at: Date | null;
}

export interface OperationIdempotencyTable {
  tenant_id: string;
  idempotency_key: string;
  actor_id: string;
  operation_id: string;
  action: string;
  payload_hash: string;
  result_json: Record<string, unknown>;
  created_at: Generated<Date>;
}

export interface TimelineScopesTable {
  tenant_id: string;
  item_type: 'file' | 'folder';
  item_id: string;
  next_seq: Generated<string>;
  projection_epoch: Generated<string>;
  updated_at: Generated<Date>;
}

export interface TimelineEntriesTable {
  id: string;
  tenant_id: string;
  item_type: 'file' | 'folder';
  item_id: string;
  seq: string;
  projection_version: Generated<number>;
  family: 'comment' | 'change' | 'activity';
  event_type: string;
  audience: 'participants' | 'internal';
  content_state: 'visible' | 'redacted' | 'deleted';
  actor_kind: 'user' | 'service' | 'system';
  actor_id: string | null;
  actor_label: string;
  summary: string;
  body_text: string | null;
  changes_json: Record<string, unknown>[] | null;
  source_name: string;
  source_event_id: string | null;
  recorded_at: Generated<Date>;
  occurred_at: Date | null;
  updated_at: Generated<Date>;
}

export interface TimelineSourceDedupTable {
  tenant_id: string;
  item_type: 'file' | 'folder';
  item_id: string;
  source_name: string;
  source_event_id: string;
  entry_id: string;
  created_at: Generated<Date>;
}

export interface TimelineSubmissionsTable {
  tenant_id: string;
  actor_id: string;
  submission_id: string;
  item_type: 'file' | 'folder';
  item_id: string;
  audience: 'participants' | 'internal';
  body_format: Generated<'plain'>;
  payload_hash: string;
  status: 'committed' | 'pending' | 'rejected';
  entry_id: string | null;
  committed_at: Date | null;
  rejection_code: string | null;
  rejection_message: string | null;
  created_at: Generated<Date>;
}

export interface TimelineCursorsTable {
  token: string;
  tenant_id: string;
  viewer_id: string;
  item_type: 'file' | 'folder';
  item_id: string;
  filter_hash: string;
  view_id: string;
  access_version: string;
  upper_seq: string;
  last_seq: string;
  expires_at: Date;
  created_at: Generated<Date>;
}

export interface DlpRulesTable {
  id: string;
  tenant_id: string;
  name: string;
  pattern: string;
  action: 'alert' | 'quarantine' | 'block';
  severity: 'low' | 'medium' | 'high';
  enabled: Generated<boolean>;
  system_managed: Generated<boolean>;
  owner_id: string;
  diagnostic_hint: Generated<string>;
  webhook_secret_hash: Generated<string>;
  version: Generated<string>;
  deleted_at: Date | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface NoteDocumentsTable {
  tenant_id: string;
  file_id: string;
  doc_schema_version: Generated<number>;
  current_version_num: Generated<number>;
  doc_json: Record<string, unknown>;
  content_sha256: string;
  plain_text_excerpt: Generated<string>;
  size_bytes: string;
  updated_by: string;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface NoteVersionsTable {
  id: string;
  tenant_id: string;
  file_id: string;
  version_num: number;
  doc_schema_version: Generated<number>;
  doc_json: Record<string, unknown>;
  content_sha256: string;
  size_bytes: string;
  comment: string | null;
  created_by: string;
  created_at: Generated<Date>;
}

export interface NoteAttachmentsTable {
  id: string;
  tenant_id: string;
  file_id: string;
  file_name: string;
  mime_type: string;
  size_bytes: string;
  content_sha256: string;
  object_key: string;
  uploaded_by: string;
  deleted_at: Date | null;
  created_at: Generated<Date>;
}

export type GovernanceTriggerEvent =
  | 'file.uploaded'
  | 'dlp.scan_completed'
  | 'file.classification_changed'
  | 'file.share_requested';

export type GovernancePurpose = 'move' | 'tag' | 'share_allow' | 'quarantine';

export type GovernanceOperationStatus =
  | 'running'
  | 'pending_approval'
  | 'committed'
  | 'rejected'
  | 'canceled'
  | 'expired'
  | 'refused'
  | 'failed';

export type GovernanceRunStatus =
  | 'running'
  | 'waiting_approval'
  | 'waiting_command'
  | 'succeeded'
  | 'failed'
  | 'canceled';

export type GovernanceApprovalStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'canceled';

export type FileShareScope = 'internal_link' | 'external_partner' | 'company_read';

export interface GovernanceRuleDefinitionsTable {
  tenant_id: string;
  rule_id: string;
  revision: number;
  content_digest: string;
  definition_json: Record<string, unknown>;
  created_by: string;
  created_at: Generated<Date>;
}

export interface GovernanceWorkflowDefinitionsTable {
  tenant_id: string;
  definition_id: string;
  revision: number;
  name: string;
  trigger_event: GovernanceTriggerEvent;
  pinned_rule_id: string;
  pinned_rule_revision: number;
  approval_policy_id: string;
  approval_policy_revision: number;
  auto_commit_when_unmatched: Generated<boolean>;
  workflow_json: Record<string, unknown>;
  content_digest: string;
  active: Generated<boolean>;
  created_by: string;
  created_at: Generated<Date>;
}

export interface GovernanceOperationsTable {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  payload_hash: string;
  trigger_event: GovernanceTriggerEvent;
  definition_id: string;
  definition_revision: number;
  target_type: 'file';
  target_id: string;
  target_version: string;
  requested_by: string;
  purpose: GovernancePurpose;
  action_payload_json: Record<string, unknown>;
  status: GovernanceOperationStatus;
  attempt_count: Generated<number>;
  result_json: Record<string, unknown> | null;
  failure_code: string | null;
  failure_reason: string | null;
  committed_at: Date | null;
  canceled_at: Date | null;
  canceled_by: string | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface GovernanceWorkflowRunsTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  definition_id: string;
  definition_revision: number;
  status: GovernanceRunStatus;
  wait_kind: string | null;
  wait_request_json: Record<string, unknown> | null;
  checkpoint_json: Record<string, unknown> | null;
  rule_evidence_json: Record<string, unknown> | null;
  run_data_json: Record<string, unknown> | null;
  error_message: string | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface GovernanceApprovalRequestsTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  run_id: string;
  approval_step_id: string;
  occurrence: Generated<number>;
  policy_id: string;
  policy_revision: number;
  definition_id: string;
  definition_revision: number;
  target_type: 'file';
  target_id: string;
  target_version: string;
  purpose: GovernancePurpose;
  requested_by: string;
  status: GovernanceApprovalStatus;
  decided_by: string | null;
  decided_at: Date | null;
  decision_reason: string | null;
  receipt_digest: string | null;
  expires_at: Date;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface FileTagsTable {
  tenant_id: string;
  file_id: string;
  tag: string;
  applied_by: string;
  operation_id: string | null;
  created_at: Generated<Date>;
}

export interface FileShareGrantsTable {
  id: string;
  tenant_id: string;
  file_id: string;
  scope: FileShareScope;
  granted_by: string;
  approved_by: string | null;
  operation_id: string;
  expires_at: Date | null;
  revoked_at: Date | null;
  created_at: Generated<Date>;
}

export interface FileObjectsTable {
  tenant_id: string;
  file_id: string;
  file_version: string;
  version_id: Generated<string>;
  mime_type: Generated<string | null>;
  object_key: string;
  content_sha256: string;
  blob_sha256: Generated<string | null>;
  restored_from_version_id: Generated<string | null>;
  size_bytes: string;
  created_by: string;
  created_at: Generated<Date>;
}

export interface StorageBlobsTable {
  tenant_id: string;
  sha256: string;
  size_bytes: string;
  object_key: string;
  ref_count: Generated<string>;
  gc_eligible_at: Date | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export type StorageBlobDeletionStatus =
  | 'pending'
  | 'processing'
  | 'deleted'
  | 'failed'
  | 'dead_letter';

export type StorageBlobDeletionStoreKind = 'sync' | 'note_attachment';

export interface StorageBlobDeletionsTable {
  id: string;
  tenant_id: string;
  store_kind: Generated<StorageBlobDeletionStoreKind>;
  sha256: string;
  object_key: string;
  size_bytes: string;
  status: Generated<StorageBlobDeletionStatus>;
  attempts: Generated<number>;
  lease_token: string | null;
  lease_expires_at: Date | null;
  last_error: string | null;
  created_at: Generated<Date>;
  deleted_at: Date | null;
}

export type LegalHoldTargetType = 'folder' | 'file' | 'user';
export type LegalHoldStatus = 'active' | 'released';

export interface LegalHoldsTable {
  id: string;
  tenant_id: string;
  name: string;
  reason: string | null;
  target_type: LegalHoldTargetType;
  target_id: string;
  status: Generated<LegalHoldStatus>;
  created_by: string;
  released_by: string | null;
  released_at: Date | null;
  created_at: Generated<Date>;
}

export type RetentionPolicyTargetType = 'folder' | 'classification';

export interface RetentionPoliciesTable {
  id: string;
  tenant_id: string;
  name: string;
  target_type: RetentionPolicyTargetType;
  target_value: string;
  retention_days: number;
  policy_version: Generated<string>;
  enabled: Generated<boolean>;
  created_by: string;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export type SyncEntityType = 'folder' | 'file' | 'permission' | 'user';
export type SyncUploadSessionStatus = 'open' | 'committed' | 'aborted';

export interface SyncChangesTable {
  seq: Generated<string>;
  tenant_id: string;
  entity_type: SyncEntityType;
  entity_id: string;
  folder_id: string | null;
  action: string;
  payload_json: Generated<Record<string, unknown>>;
  created_at: Generated<Date>;
}

export interface TenantSyncHorizonsTable {
  tenant_id: string;
  purged_before_seq: Generated<string>;
  updated_at: Generated<Date>;
}

export interface SyncUploadSessionsTable {
  id: string;
  tenant_id: string;
  actor_id: string;
  folder_id: string;
  file_id: string | null;
  file_name: string;
  relative_path: string;
  mime_type: Generated<string>;
  expected_version: string | null;
  expected_sha256: string;
  expected_sha256_required: Generated<boolean>;
  requested_classification: Generated<ClassificationLabel | null>;
  operation_id: Generated<string | null>;
  total_size_bytes: string;
  chunk_size_bytes: number;
  chunk_count: number;
  uploaded_chunks_json: Generated<Record<string, { chunkKey: string; sha256: string; sizeBytes: number }>>;
  status: Generated<SyncUploadSessionStatus>;
  authz_epoch: string;
  api_token_id: Generated<string | null>;
  expires_at: Date;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface AiClassificationSuggestionsTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  file_id: string;
  file_version: string;
  suggested_label: 'confidential' | 'internal' | 'public';
  confidence: number;
  reason: string;
  data_scope:
    | 'approved_public'
    | 'internal_cloud_allowed'
    | 'confidential_local_only'
    | 'prohibited_unknown';
  destination_zone: 'local_closed' | 'external_cloud';
  route_id: string;
  model_name: string;
  status: 'pending_review' | 'auto_applied' | 'accepted' | 'rejected';
  requested_by: string;
  decided_by: string | null;
  decided_at: Date | null;
  created_at: Generated<Date>;
}

export interface AiUsageLedgerTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  actor_id: string;
  file_id: string | null;
  data_scope:
    | 'approved_public'
    | 'internal_cloud_allowed'
    | 'confidential_local_only'
    | 'prohibited_unknown';
  destination_zone: 'local_closed' | 'external_cloud' | null;
  route_id: string | null;
  outcome: 'pending' | 'allowed' | 'blocked_egress' | 'failed' | 'stale_discarded';
  created_at: Generated<Date>;
}

export interface SessionsTable {
  id: string;
  tenant_id: string;
  user_id: string;
  token_hash: string;
  idp_issuer: string | null;
  ip_address: string | null;
  user_agent: string | null;
  expires_at: Date;
  revoked_at: Date | null;
  created_at: Generated<Date>;
}

export interface ScimTokensTable {
  id: string;
  tenant_id: string;
  name: string;
  idp_issuer: string;
  token_hash: string;
  last_used_at: Date | null;
  revoked_at: Date | null;
  created_by: string | null;
  created_at: Generated<Date>;
}

export interface ApiTokensTable {
  id: string;
  tenant_id: string;
  user_id: string;
  name: string;
  purpose: Generated<string>;
  token_prefix: string;
  token_hash: string;
  scopes: string[];
  folder_ids: string[];
  include_subfolders: Generated<boolean>;
  expires_at: Date;
  last_used_at: Date | null;
  revoked_at: Date | null;
  revoked_by: string | null;
  rotated_from_id: string | null;
  created_at: Generated<Date>;
}

export interface TenantStorageStatsTable {
  tenant_id: string;
  classification: ClassificationLabel;
  active_file_count: Generated<string>;
  active_bytes: Generated<string>;
  trashed_file_count: Generated<string>;
  trashed_bytes: Generated<string>;
  updated_at: Generated<Date>;
}

export type UploadOperationStatus =
  | 'pending'
  | 'verifying'
  | 'completed'
  | 'failed'
  | 'expired';

export interface UploadOperationsTable {
  id: string;
  tenant_id: string;
  actor_id: string;
  operation_id: string;
  request_fingerprint: string;
  folder_id: string;
  target_file_id: string | null;
  file_name: string;
  mime_type: Generated<string>;
  size_bytes: string;
  requested_classification: ClassificationLabel | null;
  conflict_policy: 'fail' | 'rename' | 'new_version';
  expected_base_version_id: string | null;
  expected_sha256: string | null;
  session_id: string | null;
  status: Generated<UploadOperationStatus>;
  retryable: Generated<boolean>;
  failure_code: string | null;
  file_id: string | null;
  version_id: string | null;
  version_num: string | null;
  sha256: string | null;
  committed_size_bytes: string | null;
  classification: ClassificationLabel | null;
  completed_at: Date | null;
  expires_at: Date;
  retention_until: Date;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface FolderAiPoliciesTable {
  tenant_id: string;
  folder_id: string;
  policy_version: Generated<string>;
  classification_requirement: Generated<'optional' | 'inherit_or_explicit' | 'explicit_required'>;
  unset_fallback_action: Generated<'reject' | 'manual_review'>;
  ai_mode: Generated<'inherit' | 'disabled' | 'metadata_only' | 'content_excerpt'>;
  allowed_route_ids: string[] | null;
  auto_enqueue_on_upload: Generated<boolean>;
  updated_by: string | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
}

export interface AiClassificationJobsTable {
  id: string;
  tenant_id: string;
  file_id: string;
  file_version: string;
  version_id: string;
  folder_id: string | null;
  operation_id: string;
  policy_version: Generated<string>;
  policy_fingerprint: string;
  effective_ai_mode: 'disabled' | 'metadata_only' | 'content_excerpt';
  allowed_route_ids: string[] | null;
  status:
    | 'queued'
    | 'running'
    | 'completed'
    | 'skipped_policy'
    | 'skipped_classified'
    | 'cancelled_revoked'
    | 'stale_discarded'
    | 'deferred_policy_unavailable'
    | 'failed';
  decision_reason: string;
  route_id: string | null;
  destination_zone: 'local_closed' | 'external_cloud' | null;
  suggestion_id: string | null;
  attempts: Generated<number>;
  max_attempts: Generated<number>;
  last_error_code: string | null;
  lease_token: string | null;
  lease_expires_at: Date | null;
  requested_by: string;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
  completed_at: Date | null;
}

export interface FileVersionRetentionsTable {
  tenant_id: string;
  file_id: string;
  version_id: string;
  file_version: string;
  policy_id: string | null;
  policy_name: string;
  policy_version: Generated<string>;
  policy_source: 'folder_policy' | 'classification_policy' | 'explicit_backfill';
  anchored_at: Date;
  retain_until: Date;
  created_at: Generated<Date>;
}

export interface PurgeJobsTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  job_kind: 'folder_purge' | 'bulk_purge' | 'version_prune' | 'scheduled_trash_purge';
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed';
  dry_run: Generated<boolean>;
  target_folder_id: string | null;
  target_ids_json: Generated<unknown>;
  processed_item_ids: Generated<unknown>;
  total_count: Generated<number>;
  purged_count: Generated<number>;
  skipped_count: Generated<number>;
  rejected_count: Generated<number>;
  cursor_index: Generated<number>;
  result_summary_json: Generated<unknown>;
  requested_by: string | null;
  created_at: Generated<Date>;
  updated_at: Generated<Date>;
  completed_at: Date | null;
}

export interface TenantPolicyChangeHistoryTable {
  id: string;
  tenant_id: string;
  operation_id: string;
  actor_id: string;
  actor_email: string | null;
  policy_field: string;
  previous_mode: ExternalShareExpiryMode;
  new_mode: ExternalShareExpiryMode;
  previous_max_days: number | null;
  new_max_days: number | null;
  reason: string | null;
  affected_share_count: Generated<number>;
  created_at: Generated<Date>;
}

export interface OltpDatabase {
  tenants: TenantsTable;
  tenant_policies: TenantPoliciesTable;
  tenant_policy_change_history: TenantPolicyChangeHistoryTable;
  users: UsersTable;
  groups: GroupsTable;
  group_members: GroupMembersTable;
  sessions: SessionsTable;
  scim_tokens: ScimTokensTable;
  api_tokens: ApiTokensTable;
  folders: FoldersTable;
  folder_closures: FolderClosuresTable;
  files: FilesTable;
  permissions: PermissionsTable;
  audit_logs: AuditLogsTable;
  outbox_events: OutboxEventsTable;
  operation_idempotency: OperationIdempotencyTable;
  timeline_scopes: TimelineScopesTable;
  timeline_entries: TimelineEntriesTable;
  timeline_source_dedup: TimelineSourceDedupTable;
  timeline_submissions: TimelineSubmissionsTable;
  timeline_cursors: TimelineCursorsTable;
  dlp_rules: DlpRulesTable;
  note_documents: NoteDocumentsTable;
  note_versions: NoteVersionsTable;
  note_attachments: NoteAttachmentsTable;
  governance_rule_definitions: GovernanceRuleDefinitionsTable;
  governance_workflow_definitions: GovernanceWorkflowDefinitionsTable;
  governance_operations: GovernanceOperationsTable;
  governance_workflow_runs: GovernanceWorkflowRunsTable;
  governance_approval_requests: GovernanceApprovalRequestsTable;
  file_tags: FileTagsTable;
  file_share_grants: FileShareGrantsTable;
  file_objects: FileObjectsTable;
  storage_blobs: StorageBlobsTable;
  storage_blob_deletions: StorageBlobDeletionsTable;
  legal_holds: LegalHoldsTable;
  retention_policies: RetentionPoliciesTable;
  tenant_storage_stats: TenantStorageStatsTable;
  sync_changes: SyncChangesTable;
  tenant_sync_horizons: TenantSyncHorizonsTable;
  sync_upload_sessions: SyncUploadSessionsTable;
  upload_operations: UploadOperationsTable;
  ai_classification_suggestions: AiClassificationSuggestionsTable;
  ai_usage_ledger: AiUsageLedgerTable;
  folder_ai_policies: FolderAiPoliciesTable;
  ai_classification_jobs: AiClassificationJobsTable;
  file_version_retentions: FileVersionRetentionsTable;
  purge_jobs: PurgeJobsTable;
}

export type FolderRow = Selectable<FoldersTable>;
export type NewFolderRow = Insertable<FoldersTable>;
export type FolderUpdate = Updateable<FoldersTable>;
export type FileRow = Selectable<FilesTable>;
export type OutboxEventRow = Selectable<OutboxEventsTable>;
