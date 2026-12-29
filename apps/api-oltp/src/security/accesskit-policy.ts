import crypto from 'node:crypto';
import {
  compilePolicy,
  SEMANTICS_VERSION,
  type CatalogDefinition,
  type CatalogRef,
  type CompiledPolicy,
  type PolicyDefinition,
  type PolicyRef,
  type PrincipalSnapshot,
} from '@accesskit/core';
import { createOwner, type Owner } from '@accesskit/enforcement';
import {
  compileProtectionProfile,
  type CompiledProtection,
} from '@accesskit/protector-json';
import { createCaslProvider } from '@accesskit/provider-casl';
import type { OltpAuthUser } from '../repositories/authorization-repository.js';

export const GOVERNANCE_MAX_OUTPUT_BYTES = 64 * 1024;
export const EXTERNAL_SHARE_POLICY_MAX_OUTPUT_BYTES = 160 * 1024;

export const FILES_ACCESSKIT_CATALOG: CatalogDefinition = {
  catalogVersion: 1,
  id: 'files-governance-catalog',
  revision: 3,
  roles: [
    { id: 'sys_admin' },
    { id: 'sec_admin' },
    { id: 'member' },
    { id: 'guest' },
    { id: 'service_governance' },
  ],
  resourceTypes: [
    {
      type: 'tenant_policy',
      attributes: [{ name: 'locked', type: 'boolean' }],
      fields: [
        { name: 'tenantId', type: 'string' },
        { name: 'advancedRolesEnabled', type: 'boolean' },
        { name: 'enforceCompanyOnlyLinks', type: 'boolean' },
        { name: 'requireWatermarkConfidential', type: 'boolean' },
        { name: 'maxLinkExpirationDays', type: 'integer' },
        { name: 'trashRetentionDays', type: 'integer' },
        { name: 'updatedBy', type: 'string' },
        { name: 'version', type: 'integer' },
        { name: 'siemHmacKeyEncrypted', type: 'string' },
      ],
      hardProhibitedFields: ['siemHmacKeyEncrypted'],
      actions: [
        {
          id: 'tenant_policy_read',
          direction: 'read',
          fields: [
            'tenantId',
            'advancedRolesEnabled',
            'enforceCompanyOnlyLinks',
            'requireWatermarkConfidential',
            'maxLinkExpirationDays',
            'trashRetentionDays',
            'updatedBy',
            'version',
          ],
        },
        {
          id: 'tenant_policy_update',
          direction: 'write',
          fields: [
            'advancedRolesEnabled',
            'enforceCompanyOnlyLinks',
            'requireWatermarkConfidential',
            'maxLinkExpirationDays',
            'trashRetentionDays',
          ],
        },
      ],
    },
    {
      type: 'external_share_expiry_policy',
      attributes: [{ name: 'locked', type: 'boolean' }],
      fields: [
        { name: 'tenantId', type: 'string' },
        { name: 'mode', type: 'string' },
        { name: 'maxDays', type: 'integer' },
        { name: 'version', type: 'string' },
        { name: 'updatedBy', type: 'string' },
        { name: 'updatedAt', type: 'string' },
        { name: 'recentHistoryJson', type: 'string' },
        { name: 'backfillExpiresAt', type: 'string' },
        { name: 'reason', type: 'string' },
        { name: 'siemHmacKeyEncrypted', type: 'string' },
      ],
      hardProhibitedFields: ['siemHmacKeyEncrypted'],
      actions: [
        {
          id: 'external_share_expiry_policy_read',
          direction: 'read',
          fields: [
            'tenantId',
            'mode',
            'maxDays',
            'version',
            'updatedBy',
            'updatedAt',
            'recentHistoryJson',
          ],
        },
        {
          id: 'external_share_expiry_policy_update',
          direction: 'write',
          fields: ['mode', 'maxDays', 'backfillExpiresAt', 'reason'],
        },
      ],
    },
    {
      type: 'dlp_rule',
      attributes: [
        { name: 'enabled', type: 'boolean' },
        { name: 'severity', type: 'string' },
        { name: 'systemManaged', type: 'boolean' },
        { name: 'ownerId', type: 'string' },
      ],
      fields: [
        { name: 'id', type: 'string' },
        { name: 'name', type: 'string' },
        { name: 'pattern', type: 'string' },
        { name: 'action', type: 'string' },
        { name: 'severity', type: 'string' },
        { name: 'enabled', type: 'boolean' },
        { name: 'systemManaged', type: 'boolean' },
        { name: 'ownerId', type: 'string' },
        { name: 'diagnosticHint', type: 'string' },
        { name: 'version', type: 'integer' },
        { name: 'webhookSecretHash', type: 'string' },
      ],
      hardProhibitedFields: ['webhookSecretHash'],
      actions: [
        {
          id: 'dlp_rule_read',
          direction: 'read',
          fields: [
            'id',
            'name',
            'pattern',
            'action',
            'severity',
            'enabled',
            'systemManaged',
            'ownerId',
            'diagnosticHint',
            'version',
          ],
        },
        {
          id: 'dlp_rule_update',
          direction: 'write',
          fields: ['name', 'pattern', 'action', 'severity', 'enabled'],
        },
      ],
    },
    {
      type: 'file_governance_record',
      attributes: [
        { name: 'classification', type: 'string' },
        { name: 'uploadState', type: 'string' },
      ],
      fields: [
        { name: 'id', type: 'string' },
        { name: 'folderId', type: 'string' },
        { name: 'name', type: 'string' },
        { name: 'classification', type: 'string' },
        { name: 'sizeBytes', type: 'integer' },
        { name: 'uploadState', type: 'string' },
        { name: 'effectiveRole', type: 'string' },
        { name: 'version', type: 'integer' },
        { name: 'r2ObjectKey', type: 'string' },
        { name: 'internalSha256', type: 'string' },
      ],
      hardProhibitedFields: ['r2ObjectKey', 'internalSha256'],
      actions: [
        {
          id: 'file_governance_read',
          direction: 'read',
          fields: [
            'id',
            'folderId',
            'name',
            'classification',
            'sizeBytes',
            'uploadState',
            'effectiveRole',
            'version',
          ],
        },
      ],
    },
    {
      type: 'api_token',
      attributes: [
        { name: 'ownerId', type: 'string' },
        { name: 'revoked', type: 'boolean' },
      ],
      fields: [
        { name: 'id', type: 'string' },
        { name: 'userId', type: 'string' },
        { name: 'name', type: 'string' },
        { name: 'purpose', type: 'string' },
        { name: 'tokenPrefix', type: 'string' },
        { name: 'scopesJson', type: 'string' },
        { name: 'folderIdsJson', type: 'string' },
        { name: 'includeSubfolders', type: 'boolean' },
        { name: 'expiresAt', type: 'string' },
        { name: 'lastUsedAt', type: 'string' },
        { name: 'revokedAt', type: 'string' },
        { name: 'rotatedFromId', type: 'string' },
        { name: 'createdAt', type: 'string' },
        { name: 'status', type: 'string' },
        { name: 'expiresInDays', type: 'integer' },
        { name: 'tokenHash', type: 'string' },
      ],
      hardProhibitedFields: ['tokenHash'],
      actions: [
        {
          id: 'api_token_read',
          direction: 'read',
          fields: [
            'id',
            'userId',
            'name',
            'purpose',
            'tokenPrefix',
            'scopesJson',
            'folderIdsJson',
            'includeSubfolders',
            'expiresAt',
            'lastUsedAt',
            'revokedAt',
            'rotatedFromId',
            'createdAt',
            'status',
          ],
        },
        {
          id: 'api_token_create',
          direction: 'write',
          fields: [
            'name',
            'purpose',
            'scopesJson',
            'folderIdsJson',
            'includeSubfolders',
            'expiresInDays',
          ],
        },
        {
          id: 'api_token_revoke',
          direction: 'write',
          fields: ['revokedAt'],
        },
        {
          id: 'api_token_rotate',
          direction: 'write',
          fields: ['revokedAt'],
        },
      ],
    },
    {
      type: 'upload_operation',
      attributes: [
        { name: 'ownerId', type: 'string' },
        { name: 'status', type: 'string' },
      ],
      fields: [
        { name: 'id', type: 'string' },
        { name: 'operationId', type: 'string' },
        { name: 'actorId', type: 'string' },
        { name: 'folderId', type: 'string' },
        { name: 'fileName', type: 'string' },
        { name: 'mimeType', type: 'string' },
        { name: 'sizeBytes', type: 'string' },
        { name: 'conflictPolicy', type: 'string' },
        { name: 'expectedBaseVersionId', type: 'string' },
        { name: 'expectedSha256', type: 'string' },
        { name: 'sessionId', type: 'string' },
        { name: 'status', type: 'string' },
        { name: 'retryable', type: 'boolean' },
        { name: 'failureCode', type: 'string' },
        { name: 'fileId', type: 'string' },
        { name: 'versionId', type: 'string' },
        { name: 'versionNum', type: 'string' },
        { name: 'sha256', type: 'string' },
        { name: 'committedSizeBytes', type: 'string' },
        { name: 'classification', type: 'string' },
        { name: 'completedAt', type: 'string' },
        { name: 'expiresAt', type: 'string' },
        { name: 'retentionUntil', type: 'string' },
        { name: 'createdAt', type: 'string' },
        { name: 'updatedAt', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'objectKey', type: 'string' },
      ],
      hardProhibitedFields: ['signedUrl', 'objectKey'],
      actions: [
        {
          id: 'upload_operation_read',
          direction: 'read',
          fields: [
            'id',
            'operationId',
            'actorId',
            'folderId',
            'fileName',
            'mimeType',
            'sizeBytes',
            'conflictPolicy',
            'expectedBaseVersionId',
            'expectedSha256',
            'sessionId',
            'status',
            'retryable',
            'failureCode',
            'fileId',
            'versionId',
            'versionNum',
            'sha256',
            'committedSizeBytes',
            'classification',
            'completedAt',
            'expiresAt',
            'retentionUntil',
            'createdAt',
            'updatedAt',
          ],
        },
      ],
    },
    {
      type: 'folder_ai_policy',
      attributes: [
        { name: 'folderId', type: 'string' },
        { name: 'hasOwnPolicy', type: 'boolean' },
      ],
      fields: [
        { name: 'folderId', type: 'string' },
        { name: 'policyVersion', type: 'string' },
        { name: 'classificationRequirement', type: 'string' },
        { name: 'unsetFallbackAction', type: 'string' },
        { name: 'aiMode', type: 'string' },
        { name: 'allowedRouteIdsJson', type: 'string' },
        { name: 'autoEnqueueOnUpload', type: 'boolean' },
        { name: 'updatedBy', type: 'string' },
        { name: 'updatedAt', type: 'string' },
        { name: 'providerApiKey', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'objectKey', type: 'string' },
      ],
      hardProhibitedFields: ['providerApiKey', 'signedUrl', 'objectKey'],
      actions: [
        {
          id: 'folder_ai_policy_read',
          direction: 'read',
          fields: [
            'folderId',
            'policyVersion',
            'classificationRequirement',
            'unsetFallbackAction',
            'aiMode',
            'allowedRouteIdsJson',
            'autoEnqueueOnUpload',
            'updatedBy',
            'updatedAt',
          ],
        },
        {
          id: 'folder_ai_policy_upsert',
          direction: 'write',
          fields: [
            'classificationRequirement',
            'unsetFallbackAction',
            'aiMode',
            'allowedRouteIdsJson',
            'autoEnqueueOnUpload',
          ],
        },
        {
          id: 'folder_ai_policy_delete',
          direction: 'write',
          fields: ['folderId'],
        },
      ],
    },
    {
      type: 'version_retention_record',
      attributes: [
        { name: 'fileId', type: 'string' },
        { name: 'versionId', type: 'string' },
        { name: 'status', type: 'string' },
        { name: 'classification', type: 'string' },
      ],
      fields: [
        { name: 'fileId', type: 'string' },
        { name: 'versionId', type: 'string' },
        { name: 'versionNum', type: 'string' },
        { name: 'status', type: 'string' },
        { name: 'policyId', type: 'string' },
        { name: 'policyName', type: 'string' },
        { name: 'policyVersion', type: 'string' },
        { name: 'policySource', type: 'string' },
        { name: 'anchoredAt', type: 'string' },
        { name: 'retainUntil', type: 'string' },
        { name: 'objectKey', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'storageBucket', type: 'string' },
      ],
      hardProhibitedFields: ['objectKey', 'signedUrl', 'storageBucket'],
      actions: [
        {
          id: 'version_retention_read',
          direction: 'read',
          fields: [
            'fileId',
            'versionId',
            'versionNum',
            'status',
            'policyId',
            'policyName',
            'policyVersion',
            'policySource',
            'anchoredAt',
            'retainUntil',
          ],
        },
      ],
    },
    {
      type: 'mcp_file_version_metadata',
      attributes: [{ name: 'classification', type: 'string' }],
      fields: [
        { name: 'fileId', type: 'string' },
        { name: 'versionId', type: 'string' },
        { name: 'versionNum', type: 'integer' },
        { name: 'sizeBytes', type: 'integer' },
        { name: 'createdAt', type: 'string' },
        { name: 'isCurrent', type: 'boolean' },
        { name: 'mimeType', type: 'string' },
        { name: 'classification', type: 'string' },
        { name: 'sha256Status', type: 'string' },
        { name: 'verifiedSha256', type: 'string' },
        { name: 'retentionStatus', type: 'string' },
        { name: 'retainUntil', type: 'string' },
        { name: 'retentionPolicySource', type: 'string' },
        { name: 'evaluatedAt', type: 'string' },
        { name: 'displayName', type: 'string' },
        { name: 'content', type: 'string' },
        { name: 'body', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'downloadUrl', type: 'string' },
        { name: 'objectKey', type: 'string' },
        { name: 'storageBucket', type: 'string' },
        { name: 'tokenHash', type: 'string' },
        { name: 'authorization', type: 'string' },
        { name: 'credentials', type: 'string' },
        { name: 'secret', type: 'string' },
        { name: 'apiKey', type: 'string' },
        { name: 'internalKey', type: 'string' },
      ],
      hardProhibitedFields: [
        'content',
        'body',
        'signedUrl',
        'downloadUrl',
        'objectKey',
        'storageBucket',
        'tokenHash',
        'authorization',
        'credentials',
        'secret',
        'apiKey',
        'internalKey',
      ],
      actions: [
        {
          id: 'mcp_file_version_read',
          direction: 'read',
          fields: [
            'fileId',
            'versionId',
            'versionNum',
            'sizeBytes',
            'createdAt',
            'isCurrent',
            'mimeType',
            'classification',
            'sha256Status',
            'verifiedSha256',
            'retentionStatus',
            'retainUntil',
            'retentionPolicySource',
            'evaluatedAt',
            'displayName',
          ],
        },
      ],
    },
    {
      type: 'mcp_file_list_item',
      attributes: [],
      fields: [
        { name: 'fileId', type: 'string' },
        { name: 'displayName', type: 'string' },
        { name: 'updatedAt', type: 'string' },
        { name: 'currentVersionId', type: 'string' },
        { name: 'content', type: 'string' },
        { name: 'body', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'downloadUrl', type: 'string' },
        { name: 'objectKey', type: 'string' },
        { name: 'storageBucket', type: 'string' },
        { name: 'tokenHash', type: 'string' },
        { name: 'authorization', type: 'string' },
        { name: 'credentials', type: 'string' },
        { name: 'secret', type: 'string' },
        { name: 'apiKey', type: 'string' },
        { name: 'internalKey', type: 'string' },
      ],
      hardProhibitedFields: [
        'content',
        'body',
        'signedUrl',
        'downloadUrl',
        'objectKey',
        'storageBucket',
        'tokenHash',
        'authorization',
        'credentials',
        'secret',
        'apiKey',
        'internalKey',
      ],
      actions: [
        {
          id: 'mcp_file_list_read',
          direction: 'read',
          fields: ['fileId', 'displayName', 'updatedAt', 'currentVersionId'],
        },
      ],
    },
    {
      type: 'mcp_version_list_item',
      attributes: [],
      fields: [
        { name: 'versionId', type: 'string' },
        { name: 'versionNum', type: 'integer' },
        { name: 'sizeBytes', type: 'integer' },
        { name: 'createdAt', type: 'string' },
        { name: 'isCurrent', type: 'boolean' },
        { name: 'content', type: 'string' },
        { name: 'body', type: 'string' },
        { name: 'signedUrl', type: 'string' },
        { name: 'downloadUrl', type: 'string' },
        { name: 'objectKey', type: 'string' },
        { name: 'storageBucket', type: 'string' },
        { name: 'tokenHash', type: 'string' },
        { name: 'authorization', type: 'string' },
        { name: 'credentials', type: 'string' },
        { name: 'secret', type: 'string' },
        { name: 'apiKey', type: 'string' },
        { name: 'internalKey', type: 'string' },
      ],
      hardProhibitedFields: [
        'content',
        'body',
        'signedUrl',
        'downloadUrl',
        'objectKey',
        'storageBucket',
        'tokenHash',
        'authorization',
        'credentials',
        'secret',
        'apiKey',
        'internalKey',
      ],
      actions: [
        {
          id: 'mcp_version_list_read',
          direction: 'read',
          fields: ['versionId', 'versionNum', 'sizeBytes', 'createdAt', 'isCurrent'],
        },
      ],
    },
  ],
};

function computeDigest(value: unknown): string {
  const json = JSON.stringify(value);
  return `sha256:${crypto.createHash('sha256').update(json, 'utf8').digest('hex')}`;
}

export const FILES_CATALOG_REF: CatalogRef = Object.freeze({
  id: FILES_ACCESSKIT_CATALOG.id,
  revision: FILES_ACCESSKIT_CATALOG.revision,
  digest: computeDigest(FILES_ACCESSKIT_CATALOG),
});

export interface TenantAccessKitBundle {
  readonly tenantId: string;
  readonly policy: PolicyDefinition;
  readonly policyRef: PolicyRef;
  readonly catalogRef: CatalogRef;
  readonly compiled: CompiledPolicy;
  readonly tenantPolicyReadProtection: CompiledProtection;
  readonly externalShareExpiryPolicyReadProtection: CompiledProtection;
  readonly dlpRuleReadProtection: CompiledProtection;
  readonly fileGovernanceReadProtection: CompiledProtection;
  readonly apiTokenReadProtection: CompiledProtection;
  readonly uploadOperationReadProtection: CompiledProtection;
  readonly folderAiPolicyReadProtection: CompiledProtection;
  readonly versionRetentionReadProtection: CompiledProtection;
  readonly mcpFileVersionReadProtection: CompiledProtection;
  readonly mcpFileListReadProtection: CompiledProtection;
  readonly mcpVersionListReadProtection: CompiledProtection;
}

const compiledBundleCache = new Map<string, TenantAccessKitBundle>();

export function clearCompiledAccessKitCache(): void {
  compiledBundleCache.clear();
}

export function buildTenantGovernancePolicy(tenantId: string): PolicyDefinition {
  return {
    schemaVersion: 1,
    semanticsVersion: SEMANTICS_VERSION,
    id: 'files-governance-policy',
    tenantId,
    revision: 3,
    mandatoryDenies: [
      {
        id: 'deny_guest_tenant_policy_read',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'tenant_policy_read',
        subjectType: 'tenant_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_tenant_policy_update',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'tenant_policy_update',
        subjectType: 'tenant_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_external_share_expiry_policy_read',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'external_share_expiry_policy_read',
        subjectType: 'external_share_expiry_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_external_share_expiry_policy_update',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'external_share_expiry_policy_update',
        subjectType: 'external_share_expiry_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_dlp_rule_read',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'dlp_rule_read',
        subjectType: 'dlp_rule',
        conditions: [],
      },
      {
        id: 'deny_guest_dlp_rule_update',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'dlp_rule_update',
        subjectType: 'dlp_rule',
        conditions: [],
      },
      {
        id: 'deny_guest_confidential_file_governance',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'file_governance_read',
        subjectType: 'file_governance_record',
        conditions: [{ field: 'classification', op: 'eq', value: 'confidential' }],
      },
      {
        id: 'deny_guest_confidential_version_retention',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'version_retention_read',
        subjectType: 'version_retention_record',
        conditions: [{ field: 'classification', op: 'eq', value: 'confidential' }],
      },
      {
        id: 'deny_guest_confidential_mcp_version',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'mcp_file_version_read',
        subjectType: 'mcp_file_version_metadata',
        conditions: [{ field: 'classification', op: 'eq', value: 'confidential' }],
      },
      {
        id: 'deny_system_managed_dlp_rule_update',
        principalKinds: ['human', 'service'],
        roles: [],
        action: 'dlp_rule_update',
        subjectType: 'dlp_rule',
        conditions: [{ field: 'systemManaged', op: 'eq', value: true }],
      },
      {
        id: 'deny_locked_tenant_policy_update',
        principalKinds: ['human', 'service'],
        roles: [],
        action: 'tenant_policy_update',
        subjectType: 'tenant_policy',
        conditions: [{ field: 'locked', op: 'eq', value: true }],
      },
      {
        id: 'deny_guest_api_token_read',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'api_token_read',
        subjectType: 'api_token',
        conditions: [],
      },
      {
        id: 'deny_guest_api_token_create',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'api_token_create',
        subjectType: 'api_token',
        conditions: [],
      },
      {
        id: 'deny_guest_api_token_revoke',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'api_token_revoke',
        subjectType: 'api_token',
        conditions: [],
      },
      {
        id: 'deny_guest_api_token_rotate',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'api_token_rotate',
        subjectType: 'api_token',
        conditions: [],
      },
      {
        id: 'deny_revoked_api_token_rotate',
        principalKinds: ['human', 'service'],
        roles: [],
        action: 'api_token_rotate',
        subjectType: 'api_token',
        conditions: [{ field: 'revoked', op: 'eq', value: true }],
      },
      {
        id: 'deny_guest_folder_ai_policy_read',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'folder_ai_policy_read',
        subjectType: 'folder_ai_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_folder_ai_policy_upsert',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'folder_ai_policy_upsert',
        subjectType: 'folder_ai_policy',
        conditions: [],
      },
      {
        id: 'deny_guest_folder_ai_policy_delete',
        principalKinds: ['human', 'service'],
        roles: ['guest'],
        action: 'folder_ai_policy_delete',
        subjectType: 'folder_ai_policy',
        conditions: [],
      },
    ],
    grants: [
      {
        id: 'grant_sys_admin_tenant_policy_read',
        principalKinds: ['human'],
        roles: ['sys_admin'],
        action: 'tenant_policy_read',
        subjectType: 'tenant_policy',
        conditions: [],
        fields: [
          'tenantId',
          'advancedRolesEnabled',
          'enforceCompanyOnlyLinks',
          'requireWatermarkConfidential',
          'maxLinkExpirationDays',
          'trashRetentionDays',
          'updatedBy',
          'version',
        ],
      },
      {
        id: 'grant_sys_admin_tenant_policy_update',
        principalKinds: ['human'],
        roles: ['sys_admin'],
        action: 'tenant_policy_update',
        subjectType: 'tenant_policy',
        conditions: [],
        fields: [
          'advancedRolesEnabled',
          'enforceCompanyOnlyLinks',
          'requireWatermarkConfidential',
          'maxLinkExpirationDays',
          'trashRetentionDays',
        ],
      },
      {
        id: 'grant_sec_admin_tenant_policy_read',
        principalKinds: ['human'],
        roles: ['sec_admin'],
        action: 'tenant_policy_read',
        subjectType: 'tenant_policy',
        conditions: [],
        fields: [
          'tenantId',
          'advancedRolesEnabled',
          'enforceCompanyOnlyLinks',
          'requireWatermarkConfidential',
          'maxLinkExpirationDays',
          'trashRetentionDays',
          'updatedBy',
          'version',
        ],
      },
      {
        id: 'grant_sys_admin_external_share_expiry_policy_read',
        principalKinds: ['human'],
        roles: ['sys_admin'],
        action: 'external_share_expiry_policy_read',
        subjectType: 'external_share_expiry_policy',
        conditions: [],
        fields: [
          'tenantId',
          'mode',
          'maxDays',
          'version',
          'updatedBy',
          'updatedAt',
          'recentHistoryJson',
        ],
      },
      {
        id: 'grant_sys_admin_external_share_expiry_policy_update',
        principalKinds: ['human'],
        roles: ['sys_admin'],
        action: 'external_share_expiry_policy_update',
        subjectType: 'external_share_expiry_policy',
        conditions: [],
        fields: ['mode', 'maxDays', 'backfillExpiresAt', 'reason'],
      },
      {
        id: 'grant_sec_admin_external_share_expiry_policy_read',
        principalKinds: ['human'],
        roles: ['sec_admin'],
        action: 'external_share_expiry_policy_read',
        subjectType: 'external_share_expiry_policy',
        conditions: [],
        fields: [
          'tenantId',
          'mode',
          'maxDays',
          'version',
          'updatedBy',
          'updatedAt',
          'recentHistoryJson',
        ],
      },
      {
        id: 'grant_sys_admin_dlp_rule_read',
        principalKinds: ['human'],
        roles: ['sys_admin'],
        action: 'dlp_rule_read',
        subjectType: 'dlp_rule',
        conditions: [],
        // Omit `pattern` for sys_admin to preserve sec_admin-only regex secrecy.
        fields: [
          'id',
          'name',
          'action',
          'severity',
          'enabled',
          'systemManaged',
          'ownerId',
          'diagnosticHint',
          'version',
        ],
      },
      {
        id: 'grant_sec_admin_dlp_rule_read',
        principalKinds: ['human'],
        roles: ['sec_admin'],
        action: 'dlp_rule_read',
        subjectType: 'dlp_rule',
        conditions: [],
        fields: [
          'id',
          'name',
          'pattern',
          'action',
          'severity',
          'enabled',
          'systemManaged',
          'ownerId',
          'diagnosticHint',
          'version',
        ],
      },
      {
        id: 'grant_sec_admin_dlp_rule_update',
        principalKinds: ['human'],
        roles: ['sec_admin'],
        action: 'dlp_rule_update',
        subjectType: 'dlp_rule',
        conditions: [],
        fields: ['name', 'pattern', 'action', 'severity', 'enabled'],
      },
      {
        id: 'grant_service_governance_dlp_rule_read',
        principalKinds: ['service'],
        roles: ['service_governance'],
        action: 'dlp_rule_read',
        subjectType: 'dlp_rule',
        conditions: [],
        fields: ['id', 'name', 'severity', 'enabled', 'version'],
      },
      {
        id: 'grant_human_file_governance_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'file_governance_read',
        subjectType: 'file_governance_record',
        conditions: [],
        fields: [
          'id',
          'folderId',
          'name',
          'classification',
          'sizeBytes',
          'uploadState',
          'effectiveRole',
          'version',
        ],
      },
      {
        id: 'grant_admin_api_token_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin'],
        action: 'api_token_read',
        subjectType: 'api_token',
        conditions: [],
        fields: [
          'id',
          'userId',
          'name',
          'purpose',
          'tokenPrefix',
          'scopesJson',
          'folderIdsJson',
          'includeSubfolders',
          'expiresAt',
          'lastUsedAt',
          'revokedAt',
          'rotatedFromId',
          'createdAt',
          'status',
        ],
      },
      {
        id: 'grant_member_api_token_read',
        principalKinds: ['human'],
        roles: ['member'],
        action: 'api_token_read',
        subjectType: 'api_token',
        conditions: [{ field: 'ownerId', op: 'eqPrincipalId' }],
        fields: [
          'id',
          'userId',
          'name',
          'purpose',
          'tokenPrefix',
          'scopesJson',
          'folderIdsJson',
          'includeSubfolders',
          'expiresAt',
          'lastUsedAt',
          'revokedAt',
          'rotatedFromId',
          'createdAt',
          'status',
        ],
      },
      {
        id: 'grant_member_api_token_create',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member'],
        action: 'api_token_create',
        subjectType: 'api_token',
        conditions: [],
        fields: [
          'name',
          'purpose',
          'scopesJson',
          'folderIdsJson',
          'includeSubfolders',
          'expiresInDays',
        ],
      },
      {
        id: 'grant_admin_api_token_revoke',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin'],
        action: 'api_token_revoke',
        subjectType: 'api_token',
        conditions: [],
        fields: ['revokedAt'],
      },
      {
        id: 'grant_member_api_token_revoke',
        principalKinds: ['human'],
        roles: ['member'],
        action: 'api_token_revoke',
        subjectType: 'api_token',
        conditions: [{ field: 'ownerId', op: 'eqPrincipalId' }],
        fields: ['revokedAt'],
      },
      {
        id: 'grant_owner_api_token_rotate',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member'],
        action: 'api_token_rotate',
        subjectType: 'api_token',
        conditions: [{ field: 'ownerId', op: 'eqPrincipalId' }],
        fields: ['revokedAt'],
      },
      {
        id: 'grant_owner_upload_operation_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'upload_operation_read',
        subjectType: 'upload_operation',
        conditions: [{ field: 'ownerId', op: 'eqPrincipalId' }],
        fields: [
          'id',
          'operationId',
          'actorId',
          'folderId',
          'fileName',
          'mimeType',
          'sizeBytes',
          'conflictPolicy',
          'expectedBaseVersionId',
          'expectedSha256',
          'sessionId',
          'status',
          'retryable',
          'failureCode',
          'fileId',
          'versionId',
          'versionNum',
          'sha256',
          'committedSizeBytes',
          'classification',
          'completedAt',
          'expiresAt',
          'retentionUntil',
          'createdAt',
          'updatedAt',
        ],
      },
      {
        id: 'grant_admin_folder_ai_policy_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin'],
        action: 'folder_ai_policy_read',
        subjectType: 'folder_ai_policy',
        conditions: [],
        fields: [
          'folderId',
          'policyVersion',
          'classificationRequirement',
          'unsetFallbackAction',
          'aiMode',
          'allowedRouteIdsJson',
          'autoEnqueueOnUpload',
          'updatedBy',
          'updatedAt',
        ],
      },
      {
        id: 'grant_admin_folder_ai_policy_upsert',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin'],
        action: 'folder_ai_policy_upsert',
        subjectType: 'folder_ai_policy',
        conditions: [],
        fields: [
          'classificationRequirement',
          'unsetFallbackAction',
          'aiMode',
          'allowedRouteIdsJson',
          'autoEnqueueOnUpload',
        ],
      },
      {
        id: 'grant_admin_folder_ai_policy_delete',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin'],
        action: 'folder_ai_policy_delete',
        subjectType: 'folder_ai_policy',
        conditions: [],
        fields: ['folderId'],
      },
      {
        id: 'grant_human_version_retention_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'version_retention_read',
        subjectType: 'version_retention_record',
        conditions: [],
        fields: [
          'fileId',
          'versionId',
          'versionNum',
          'status',
          'policyId',
          'policyName',
          'policyVersion',
          'policySource',
          'anchoredAt',
          'retainUntil',
        ],
      },
      {
        id: 'grant_human_mcp_file_version_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'mcp_file_version_read',
        subjectType: 'mcp_file_version_metadata',
        conditions: [],
        fields: [
          'fileId',
          'versionId',
          'versionNum',
          'sizeBytes',
          'createdAt',
          'isCurrent',
          'mimeType',
          'classification',
          'sha256Status',
          'verifiedSha256',
          'retentionStatus',
          'retainUntil',
          'retentionPolicySource',
          'evaluatedAt',
          'displayName',
        ],
      },
      {
        id: 'grant_human_mcp_file_list_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'mcp_file_list_read',
        subjectType: 'mcp_file_list_item',
        conditions: [],
        fields: ['fileId', 'displayName', 'updatedAt', 'currentVersionId'],
      },
      {
        id: 'grant_human_mcp_version_list_read',
        principalKinds: ['human'],
        roles: ['sys_admin', 'sec_admin', 'member', 'guest'],
        action: 'mcp_version_list_read',
        subjectType: 'mcp_version_list_item',
        conditions: [],
        fields: ['versionId', 'versionNum', 'sizeBytes', 'createdAt', 'isCurrent'],
      },
    ],
  };
}

export function compileTenantAccessKitBundle(
  tenantId: string,
  options?: { bypassCache?: boolean }
): TenantAccessKitBundle {
  if (!options?.bypassCache) {
    const cached = compiledBundleCache.get(tenantId);
    if (cached) return cached;
  }

  const policy = buildTenantGovernancePolicy(tenantId);
  const policyRef: PolicyRef = {
    id: policy.id,
    revision: policy.revision,
    digest: computeDigest(policy),
    semanticsVersion: SEMANTICS_VERSION,
  };

  const compileRes = compilePolicy(
    policy,
    policyRef,
    FILES_ACCESSKIT_CATALOG,
    FILES_CATALOG_REF,
    createCaslProvider()
  );
  if (compileRes.status !== 'ok') {
    throw new Error(
      `AccessKit policy compile failed: ${compileRes.reasonCode} (${compileRes.stage})`
    );
  }

  const tenantPolicyReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-tenant-policy-read-v1',
      revision: 1,
      resourceType: 'tenant_policy',
      action: 'tenant_policy_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (tenantPolicyReadProtectionRes.status !== 'ok') {
    throw new Error(
      `tenant_policy protection compile failed: ${tenantPolicyReadProtectionRes.detail}`
    );
  }

  const dlpRuleReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-dlp-rule-read-v1',
      revision: 1,
      resourceType: 'dlp_rule',
      action: 'dlp_rule_read',
      mask: '[REDACTED]',
      rules: [{ field: 'diagnosticHint', effect: 'mask' }],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (dlpRuleReadProtectionRes.status !== 'ok') {
    throw new Error(
      `dlp_rule protection compile failed: ${dlpRuleReadProtectionRes.detail}`
    );
  }

  const fileGovernanceReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-file-governance-read-v1',
      revision: 1,
      resourceType: 'file_governance_record',
      action: 'file_governance_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (fileGovernanceReadProtectionRes.status !== 'ok') {
    throw new Error(
      `file_governance protection compile failed: ${fileGovernanceReadProtectionRes.detail}`
    );
  }

  const apiTokenReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-api-token-read-v1',
      revision: 1,
      resourceType: 'api_token',
      action: 'api_token_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (apiTokenReadProtectionRes.status !== 'ok') {
    throw new Error(
      `api_token protection compile failed: ${apiTokenReadProtectionRes.detail}`
    );
  }

  const uploadOperationReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-upload-operation-read-v1',
      revision: 1,
      resourceType: 'upload_operation',
      action: 'upload_operation_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (uploadOperationReadProtectionRes.status !== 'ok') {
    throw new Error(
      `upload_operation protection compile failed: ${uploadOperationReadProtectionRes.detail}`
    );
  }

  const folderAiPolicyReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-folder-ai-policy-read-v1',
      revision: 1,
      resourceType: 'folder_ai_policy',
      action: 'folder_ai_policy_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (folderAiPolicyReadProtectionRes.status !== 'ok') {
    throw new Error(
      `folder_ai_policy protection compile failed: ${folderAiPolicyReadProtectionRes.detail}`
    );
  }

  const versionRetentionReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-version-retention-read-v1',
      revision: 1,
      resourceType: 'version_retention_record',
      action: 'version_retention_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (versionRetentionReadProtectionRes.status !== 'ok') {
    throw new Error(
      `version_retention_record protection compile failed: ${versionRetentionReadProtectionRes.detail}`
    );
  }

  const mcpFileVersionReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-mcp-file-version-read-v1',
      revision: 1,
      resourceType: 'mcp_file_version_metadata',
      action: 'mcp_file_version_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (mcpFileVersionReadProtectionRes.status !== 'ok') {
    throw new Error(
      `mcp_file_version_metadata protection compile failed: ${mcpFileVersionReadProtectionRes.detail}`
    );
  }

  const mcpFileListReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-mcp-file-list-read-v1',
      revision: 1,
      resourceType: 'mcp_file_list_item',
      action: 'mcp_file_list_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (mcpFileListReadProtectionRes.status !== 'ok') {
    throw new Error(
      `mcp_file_list_item protection compile failed: ${mcpFileListReadProtectionRes.detail}`
    );
  }

  const mcpVersionListReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-mcp-version-list-read-v1',
      revision: 1,
      resourceType: 'mcp_version_list_item',
      action: 'mcp_version_list_read',
      rules: [],
    },
    { maxOutputBytes: GOVERNANCE_MAX_OUTPUT_BYTES }
  );
  if (mcpVersionListReadProtectionRes.status !== 'ok') {
    throw new Error(
      `mcp_version_list_item protection compile failed: ${mcpVersionListReadProtectionRes.detail}`
    );
  }

  const externalShareExpiryPolicyReadProtectionRes = compileProtectionProfile(
    compileRes.compiled,
    {
      profileId: 'files-external-share-expiry-policy-read-v1',
      revision: 1,
      resourceType: 'external_share_expiry_policy',
      action: 'external_share_expiry_policy_read',
      rules: [],
    },
    { maxOutputBytes: EXTERNAL_SHARE_POLICY_MAX_OUTPUT_BYTES }
  );
  if (externalShareExpiryPolicyReadProtectionRes.status !== 'ok') {
    throw new Error(
      `external_share_expiry_policy protection compile failed: ${externalShareExpiryPolicyReadProtectionRes.detail}`
    );
  }

  const bundle: TenantAccessKitBundle = Object.freeze({
    tenantId,
    policy,
    policyRef,
    catalogRef: FILES_CATALOG_REF,
    compiled: compileRes.compiled,
    tenantPolicyReadProtection: tenantPolicyReadProtectionRes.protection,
    externalShareExpiryPolicyReadProtection:
      externalShareExpiryPolicyReadProtectionRes.protection,
    dlpRuleReadProtection: dlpRuleReadProtectionRes.protection,
    fileGovernanceReadProtection: fileGovernanceReadProtectionRes.protection,
    apiTokenReadProtection: apiTokenReadProtectionRes.protection,
    uploadOperationReadProtection: uploadOperationReadProtectionRes.protection,
    folderAiPolicyReadProtection: folderAiPolicyReadProtectionRes.protection,
    versionRetentionReadProtection: versionRetentionReadProtectionRes.protection,
    mcpFileVersionReadProtection: mcpFileVersionReadProtectionRes.protection,
    mcpFileListReadProtection: mcpFileListReadProtectionRes.protection,
    mcpVersionListReadProtection: mcpVersionListReadProtectionRes.protection,
  });

  if (!options?.bypassCache) {
    compiledBundleCache.set(tenantId, bundle);
  }
  return bundle;
}

export function formatAccessEpoch(
  tenantAuthzEpoch: string | bigint,
  userPermissionEpoch: string | bigint
): string {
  return `${tenantAuthzEpoch.toString()}:${userPermissionEpoch.toString()}`;
}

export function toPrincipalSnapshot(
  user: Pick<OltpAuthUser, 'id' | 'tenantId' | 'role' | 'userType' | 'status'>,
  accessEpoch: string
): PrincipalSnapshot {
  const isActive = user.status === 'active';
  const roles = user.userType === 'guest' ? ['guest'] : [user.role];
  return {
    id: user.id,
    kind: 'human',
    tenantId: user.tenantId,
    active: isActive,
    membershipActive: isActive,
    roles,
    accessEpoch,
  };
}

/**
 * Host view coordinator backed by `@accesskit/enforcement`'s `createOwner()`
 * so stale in-flight governance fetches cannot overwrite newer viewer/scope state (`AC-12`).
 */
export function createGovernanceViewCoordinator(): Owner {
  return createOwner();
}
