/**
 * Non-linear 8-role capability authorization model for Enterprise OLTP (`ARC-03` / `SEC-06`).
 *
 * Parity with `apps/api/src/services/capabilities.ts`: roles are NOT totally ordered
 * (`uploader` and `previewer` are orthogonal), so both single-item checks and SQL
 * list/search predicates must derive allowed roles from `CAPABILITIES` / `ROLE_CAPABILITIES`.
 */

export type ClassificationLabel = 'unset' | 'confidential' | 'internal' | 'public';

export const CLASSIFICATION_RANK: Record<ClassificationLabel, number> = {
  unset: 0,
  public: 1,
  internal: 2,
  confidential: 3,
};

export function pickStricterClassification(
  a: ClassificationLabel,
  b: ClassificationLabel
): ClassificationLabel {
  return CLASSIFICATION_RANK[a] >= CLASSIFICATION_RANK[b] ? a : b;
}

export type UserRole = 'sys_admin' | 'sec_admin' | 'member';
export type UserType = 'member' | 'guest';

/**
 * Tenant admin roles (`sys_admin` / `sec_admin`) only apply to active
 * non-guest principals; `guest` accounts are isolated from admin surfaces.
 */
export function isTenantAdmin(user: {
  role: UserRole;
  userType?: UserType;
  status?: 'active' | 'suspended';
}): boolean {
  return (
    (user.status === undefined || user.status === 'active') &&
    user.userType !== 'guest' &&
    (user.role === 'sys_admin' || user.role === 'sec_admin')
  );
}

export type ResourceRole =
  | 'owner'
  | 'co_owner'
  | 'editor'
  | 'viewer_uploader'
  | 'previewer_uploader'
  | 'viewer'
  | 'previewer'
  | 'uploader';

export const RESOURCE_ROLES = [
  'owner',
  'co_owner',
  'editor',
  'viewer_uploader',
  'previewer_uploader',
  'viewer',
  'previewer',
  'uploader',
] as const satisfies readonly ResourceRole[];

export const ADVANCED_RESOURCE_ROLES: ReadonlySet<ResourceRole> = new Set<ResourceRole>([
  'uploader',
  'viewer_uploader',
  'previewer_uploader',
]);

export const LEGACY_RESOURCE_ROLES: ReadonlySet<ResourceRole> = new Set<ResourceRole>([
  'owner',
  'co_owner',
  'editor',
  'viewer',
  'previewer',
]);

export const CAPABILITIES = [
  'folder.list',
  'folder.traverse',
  'folder.create',
  'folder.rename',
  'folder.move',
  'folder.delete',
  'folder.delete_root',
  'folder.settings',
  'item.preview',
  'item.download',
  'item.upload_new',
  'item.upload_version',
  'item.edit_content',
  'item.rename',
  'item.move',
  'item.delete',
  'metadata.edit',
  'classification.edit',
  'permission.view',
  'permission.invite',
  'permission.manage',
  'share_link.create',
  'share_link.manage',
  'trash.restore',
  'trash.purge',
  'owner.transfer',
] as const;

export type Capability = (typeof CAPABILITIES)[number];

function capabilitySet(...capabilities: Capability[]): ReadonlySet<Capability> {
  return new Set<Capability>(capabilities);
}

const OWNER_CAPABILITIES = capabilitySet(...CAPABILITIES);

const CO_OWNER_CAPABILITIES = capabilitySet(
  ...CAPABILITIES.filter(
    (capability) =>
      capability !== 'owner.transfer' && capability !== 'folder.delete_root'
  )
);

const EDITOR_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'folder.create',
  'folder.rename',
  'folder.move',
  'folder.delete',
  'item.preview',
  'item.download',
  'item.upload_new',
  'item.upload_version',
  'item.edit_content',
  'item.rename',
  'item.move',
  'item.delete',
  'metadata.edit',
  'classification.edit',
  'permission.view',
  'share_link.create',
  'share_link.manage',
  'trash.restore'
);

const VIEWER_UPLOADER_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'folder.create',
  'item.preview',
  'item.download',
  'item.upload_new',
  'item.upload_version',
  'item.edit_content',
  'permission.view',
  'share_link.create'
);

const PREVIEWER_UPLOADER_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'folder.create',
  'item.preview',
  'item.upload_new'
);

const VIEWER_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'item.preview',
  'item.download',
  'permission.view'
);

const PREVIEWER_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'item.preview'
);

const UPLOADER_CAPABILITIES = capabilitySet(
  'folder.list',
  'folder.traverse',
  'folder.create',
  'item.upload_new'
);

export const ROLE_CAPABILITIES: Record<ResourceRole, ReadonlySet<Capability>> = {
  owner: OWNER_CAPABILITIES,
  co_owner: CO_OWNER_CAPABILITIES,
  editor: EDITOR_CAPABILITIES,
  viewer_uploader: VIEWER_UPLOADER_CAPABILITIES,
  previewer_uploader: PREVIEWER_UPLOADER_CAPABILITIES,
  viewer: VIEWER_CAPABILITIES,
  previewer: PREVIEWER_CAPABILITIES,
  uploader: UPLOADER_CAPABILITIES,
};

export interface EffectiveAccess {
  effectiveRole: ResourceRole | null;
  capabilities: Capability[];
}

export function isResourceRole(value: unknown): value is ResourceRole {
  return (
    typeof value === 'string' &&
    (RESOURCE_ROLES as readonly string[]).includes(value)
  );
}

export function isAdvancedResourceRole(role: ResourceRole | null | undefined): boolean {
  return role !== null && role !== undefined && ADVANCED_RESOURCE_ROLES.has(role);
}

export function orderCapabilities(capabilities: Iterable<Capability>): Capability[] {
  const set = capabilities instanceof Set ? capabilities : new Set(capabilities);
  return CAPABILITIES.filter((capability) => set.has(capability));
}

export function capabilitiesForRole(role: ResourceRole): Capability[] {
  return orderCapabilities(ROLE_CAPABILITIES[role]);
}

export function capabilitiesForRoles(
  roles: Iterable<ResourceRole | null | undefined>
): Capability[] {
  const capabilities = new Set<Capability>();
  for (const role of roles) {
    if (!role || !isResourceRole(role)) continue;
    for (const capability of ROLE_CAPABILITIES[role]) capabilities.add(capability);
  }
  return orderCapabilities(capabilities);
}

/**
 * Non-linear join across granted roles:
 * `viewer` + `uploader` => `viewer_uploader`, `previewer` + `uploader` => `previewer_uploader`.
 */
export function joinRoles(
  roles: Iterable<ResourceRole | null | undefined>
): ResourceRole | null {
  const granted = new Set<ResourceRole>();
  for (const role of roles) {
    if (isResourceRole(role)) granted.add(role);
  }
  if (granted.size === 0) return null;
  if (granted.has('owner')) return 'owner';
  if (granted.has('co_owner')) return 'co_owner';
  if (granted.has('editor')) return 'editor';

  let hasPreview = false;
  let hasDownload = false;
  let hasUploadNew = false;
  for (const role of granted) {
    const capabilities = ROLE_CAPABILITIES[role];
    if (capabilities.has('item.preview')) hasPreview = true;
    if (capabilities.has('item.download')) hasDownload = true;
    if (capabilities.has('item.upload_new')) hasUploadNew = true;
  }

  if (hasPreview && hasDownload && hasUploadNew) return 'viewer_uploader';
  if (hasPreview && hasUploadNew) return 'previewer_uploader';
  if (hasPreview && hasDownload) return 'viewer';
  if (hasPreview) return 'previewer';
  if (hasUploadNew) return 'uploader';
  return null;
}

export function synthesizeEffectiveAccess(
  roles: Iterable<ResourceRole | null | undefined>
): EffectiveAccess {
  const granted = [...new Set([...roles].filter(isResourceRole))];
  const effectiveRole = joinRoles(granted);
  if (!effectiveRole) {
    return { effectiveRole: null, capabilities: [] };
  }
  const capabilities = new Set<Capability>(ROLE_CAPABILITIES[effectiveRole]);
  for (const role of granted) {
    for (const capability of ROLE_CAPABILITIES[role]) capabilities.add(capability);
  }
  return {
    effectiveRole,
    capabilities: orderCapabilities(capabilities),
  };
}

export function can(
  capabilities: ReadonlySet<Capability> | readonly Capability[] | null | undefined,
  capability: Capability
): boolean {
  if (!capabilities) return false;
  if (Array.isArray(capabilities)) {
    return (capabilities as readonly Capability[]).includes(capability);
  }
  return (capabilities as ReadonlySet<Capability>).has(capability);
}

export function rolesWithCapability(capability: Capability): ResourceRole[] {
  return RESOURCE_ROLES.filter((role) =>
    ROLE_CAPABILITIES[role].has(capability)
  );
}

export function filterFileTargetRoles(
  roles: Iterable<ResourceRole | null | undefined>
): ResourceRole[] {
  const result: ResourceRole[] = [];
  for (const role of roles) {
    if (!isResourceRole(role)) continue;
    if (ADVANCED_RESOURCE_ROLES.has(role)) continue;
    result.push(role);
  }
  return result;
}

/** Folder roles granting `item.preview` (single source of truth shared with SQL queries). */
export const FILE_PREVIEW_FOLDER_ROLES: readonly ResourceRole[] =
  rolesWithCapability('item.preview');

/** Direct file roles granting `item.preview` (folder-only advanced roles excluded). */
export const FILE_PREVIEW_DIRECT_FILE_ROLES: readonly ResourceRole[] =
  filterFileTargetRoles(FILE_PREVIEW_FOLDER_ROLES);
