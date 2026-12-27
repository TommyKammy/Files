const keys = (...names: string[]): ReadonlySet<string> => new Set(names);

// ---------------------------------------------------------------------------
// Shared Key Definitions (Zero-import leaf module to prevent ESM cycles)
// Single Source of Truth across /api/*, /v1/oltp/*, domains, and repositories
// ---------------------------------------------------------------------------

export const API_TOKEN_CREATE_KEYS = keys(
  'name',
  'purpose',
  'scopes',
  'folderIds',
  'includeSubfolders',
  'expiresInDays'
);

export const TIMELINE_PLAIN_BODY_KEYS = keys('format', 'text');

export const TIMELINE_COMMENT_CREATE_OLTP_KEYS = keys(
  'itemType',
  'itemId',
  'submissionId',
  'audience',
  'body'
);

export const TIMELINE_COMMENT_CREATE_WEB_KEYS = keys(
  'submissionId',
  'audience',
  'body'
);

export const TIMELINE_COMMENT_EDIT_KEYS = keys('body');

export const FOLDER_AI_POLICY_PUT_KEYS = keys(
  'classificationRequirement',
  'unsetFallbackAction',
  'aiMode',
  'allowedRouteIds',
  'autoEnqueueOnUpload'
);

export const TENANT_POLICY_WRITABLE_KEYS = keys(
  'advancedRolesEnabled',
  'enforceCompanyOnlyLinks',
  'requireWatermarkConfidential',
  'maxLinkExpirationDays',
  'trashRetentionDays'
);

export const TENANT_POLICY_RESTRICTED_KEYS = keys(
  'tenantId',
  'updatedBy',
  'version',
  'siemHmacKeyEncrypted'
);

export const DLP_RULE_WRITABLE_KEYS = keys(
  'name',
  'pattern',
  'action',
  'severity',
  'enabled'
);

export const DLP_RULE_RESTRICTED_KEYS = keys(
  'id',
  'systemManaged',
  'ownerId',
  'diagnosticHint',
  'version',
  'webhookSecretHash'
);
