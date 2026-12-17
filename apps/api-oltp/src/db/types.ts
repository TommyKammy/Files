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
  updated_by: string | null;
  updated_at: Generated<Date>;
}

export interface UsersTable {
  id: string;
  tenant_id: string;
  email: string;
  display_name: string;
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

export interface OltpDatabase {
  tenants: TenantsTable;
  tenant_policies: TenantPoliciesTable;
  users: UsersTable;
  groups: GroupsTable;
  group_members: GroupMembersTable;
  folders: FoldersTable;
  folder_closures: FolderClosuresTable;
  files: FilesTable;
  permissions: PermissionsTable;
  audit_logs: AuditLogsTable;
  outbox_events: OutboxEventsTable;
  operation_idempotency: OperationIdempotencyTable;
}

export type FolderRow = Selectable<FoldersTable>;
export type NewFolderRow = Insertable<FoldersTable>;
export type FolderUpdate = Updateable<FoldersTable>;
export type FileRow = Selectable<FilesTable>;
export type OutboxEventRow = Selectable<OutboxEventsTable>;
