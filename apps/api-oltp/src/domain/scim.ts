export const SCIM_CORE_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_ENTERPRISE_USER_SCHEMA =
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
export const SCIM_CORE_GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
export const SCIM_LIST_RESPONSE_SCHEMA =
  'urn:ietf:params:scim:api:messages:2.0:ListResponse';
export const SCIM_ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';
export const SCIM_SP_CONFIG_SCHEMA =
  'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig';
export const SCIM_CONTENT_TYPE = 'application/scim+json; charset=utf-8';

export interface ScimGroupMemberRef {
  value: string;
  display: string;
}

export interface ScimUserDbRow {
  id: string;
  tenant_id: string;
  idp_issuer: string | null;
  external_idp_id: string | null;
  email: string;
  display_name: string;
  given_name: string | null;
  family_name: string | null;
  department: string | null;
  status: 'active' | 'suspended';
  created_at: Date;
  updated_at: Date;
}

export interface ScimGroupDbRow {
  id: string;
  tenant_id: string;
  external_idp_id: string | null;
  name: string;
  created_at: Date;
}

export interface ScimUserName {
  formatted?: string;
  givenName?: string;
  familyName?: string;
}

export interface ScimUserResource {
  schemas: string[];
  id: string;
  externalId?: string;
  userName: string;
  name?: ScimUserName;
  displayName: string;
  emails: Array<{ value: string; type: 'work'; primary: true }>;
  active: boolean;
  meta: {
    resourceType: 'User';
    created: string;
    lastModified: string;
  };
  [SCIM_ENTERPRISE_USER_SCHEMA]?: { department: string };
}

export interface ScimGroupResource {
  schemas: string[];
  id: string;
  externalId?: string;
  displayName: string;
  members: ScimGroupMemberRef[];
  meta: {
    resourceType: 'Group';
    created: string;
  };
}

export interface ScimErrorResponse {
  schemas: [typeof SCIM_ERROR_SCHEMA];
  status: string;
  scimType?: string;
  detail: string;
}

export interface ScimListResponse<T> {
  schemas: [typeof SCIM_LIST_RESPONSE_SCHEMA];
  totalResults: number;
  startIndex: number;
  itemsPerPage: number;
  Resources: T[];
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function toScimUserResource(row: ScimUserDbRow): ScimUserResource {
  const schemas = row.department
    ? [SCIM_CORE_USER_SCHEMA, SCIM_ENTERPRISE_USER_SCHEMA]
    : [SCIM_CORE_USER_SCHEMA];
  const resource: ScimUserResource = {
    schemas,
    id: row.id,
    ...(row.external_idp_id ? { externalId: row.external_idp_id } : {}),
    userName: row.email,
    name: {
      formatted: row.display_name,
      ...(row.given_name ? { givenName: row.given_name } : {}),
      ...(row.family_name ? { familyName: row.family_name } : {}),
    },
    displayName: row.display_name,
    emails: [{ value: row.email, type: 'work', primary: true }],
    active: row.status === 'active',
    meta: {
      resourceType: 'User',
      created: row.created_at.toISOString(),
      lastModified: row.updated_at.toISOString(),
    },
  };
  if (row.department) {
    resource[SCIM_ENTERPRISE_USER_SCHEMA] = { department: row.department };
  }
  return resource;
}

export function toScimGroupResource(
  row: ScimGroupDbRow,
  members: ScimGroupMemberRef[]
): ScimGroupResource {
  return {
    schemas: [SCIM_CORE_GROUP_SCHEMA],
    id: row.id,
    ...(row.external_idp_id ? { externalId: row.external_idp_id } : {}),
    displayName: row.name,
    members,
    meta: {
      resourceType: 'Group',
      created: row.created_at.toISOString(),
    },
  };
}

export function scimErrorBody(
  status: number,
  detail: string,
  scimType?: string
): ScimErrorResponse {
  return {
    schemas: [SCIM_ERROR_SCHEMA],
    status: String(status),
    ...(scimType ? { scimType } : {}),
    detail,
  };
}

export function scimListResponse<T>(
  resources: T[],
  totalResults: number,
  startIndex: number
): ScimListResponse<T> {
  return {
    schemas: [SCIM_LIST_RESPONSE_SCHEMA],
    totalResults,
    startIndex,
    itemsPerPage: resources.length,
    Resources: resources,
  };
}

export function scimServiceProviderConfig() {
  return {
    schemas: [SCIM_SP_CONFIG_SCHEMA],
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 200 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [
      {
        type: 'oauthbearertoken',
        name: 'OAuth Bearer Token',
        description: 'Tenant-scoped SCIM 2.0 Bearer Token',
        specUri: 'https://www.rfc-editor.org/info/rfc6750',
        primary: true,
      },
    ],
  };
}

export function parseScimBoolean(value: unknown): boolean | undefined {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1') return true;
    if (normalized === 'false' || normalized === '0') return false;
  }
  return undefined;
}

export function parseScimFilterEq(
  rawFilter: string | undefined | null
): { attr: string; value: string } | null {
  if (!rawFilter) return null;
  const match = rawFilter
    .trim()
    .match(/^([a-zA-Z0-9_.:[\]-]+)\s+eq\s+(?:"([^"]*)"|'([^']*)')$/i);
  if (!match) return null;
  return {
    attr: match[1].trim(),
    value: (match[2] ?? match[3] ?? '').trim(),
  };
}

export function parseScimPagination(
  startIndexParam: string | undefined,
  countParam: string | undefined
): { startIndex: number; limit: number; offset: number } {
  const parsedStart = Number.parseInt(startIndexParam ?? '1', 10);
  const startIndex = Number.isFinite(parsedStart) && parsedStart >= 1 ? parsedStart : 1;
  const parsedCount = Number.parseInt(countParam ?? '100', 10);
  const limit = Number.isFinite(parsedCount)
    ? Math.min(Math.max(parsedCount, 0), 200)
    : 100;
  return {
    startIndex,
    limit,
    offset: startIndex - 1,
  };
}

function normalizeEmailString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  return trimmed.includes('@') && trimmed.length > 2 ? trimmed : null;
}

function extractEmailFromEmailsList(emails: unknown): string | null {
  if (!Array.isArray(emails)) return null;
  let firstCandidate: string | null = null;
  for (const item of emails) {
    if (!isRecord(item)) continue;
    const candidate = normalizeEmailString(item.value);
    if (!candidate) continue;
    if (item.primary === true) return candidate;
    if (!firstCandidate) firstCandidate = candidate;
  }
  return firstCandidate;
}

const MAX_NAME_PART_LENGTH = 120;

function normalizeNamePart(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed.slice(0, MAX_NAME_PART_LENGTH) : null;
}

function extractDisplayNameFromParts(nameObj: unknown): string | null {
  if (!isRecord(nameObj)) return null;
  if (typeof nameObj.formatted === 'string' && nameObj.formatted.trim()) {
    return nameObj.formatted.trim();
  }
  const given = normalizeNamePart(nameObj.givenName) ?? '';
  const family = normalizeNamePart(nameObj.familyName) ?? '';
  return `${given} ${family}`.trim() || null;
}

const ENTERPRISE_DEPT_COLON = `${SCIM_ENTERPRISE_USER_SCHEMA}:department`;
const ENTERPRISE_DEPT_DOT = `${SCIM_ENTERPRISE_USER_SCHEMA}.department`;

export interface NormalizedScimUserInput {
  externalIdpId: string | null;
  email: string;
  displayName: string;
  givenName: string | null;
  familyName: string | null;
  department: string | null;
  active?: boolean;
}

export interface ScimUserPatchUpdates {
  externalIdpId?: string | null;
  email?: string;
  displayName?: string;
  givenName?: string | null;
  familyName?: string | null;
  department?: string | null;
  active?: boolean;
}

function extractDepartmentFromPayload(raw: Record<string, unknown>): string | null | undefined {
  if (ENTERPRISE_DEPT_COLON in raw) {
    const val = raw[ENTERPRISE_DEPT_COLON];
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  }
  if (ENTERPRISE_DEPT_DOT in raw) {
    const val = raw[ENTERPRISE_DEPT_DOT];
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  }
  const extObj = raw[SCIM_ENTERPRISE_USER_SCHEMA];
  if (isRecord(extObj) && 'department' in extObj) {
    const val = extObj.department;
    return typeof val === 'string' && val.trim() ? val.trim() : null;
  }
  return undefined;
}

export function normalizeScimUserPayload(raw: unknown): NormalizedScimUserInput {
  if (!isRecord(raw)) {
    throw new Error('SCIM User payload must be a JSON object');
  }
  const email =
    extractEmailFromEmailsList(raw.emails) ??
    normalizeEmailString(raw.userName);
  if (!email) {
    throw new Error('SCIM User payload requires valid userName or emails[].value');
  }
  const givenName = isRecord(raw.name) ? normalizeNamePart(raw.name.givenName) : null;
  const familyName = isRecord(raw.name) ? normalizeNamePart(raw.name.familyName) : null;
  const displayName =
    (typeof raw.displayName === 'string' && raw.displayName.trim()) ||
    extractDisplayNameFromParts(raw.name) ||
    email;
  const externalIdpId =
    typeof raw.externalId === 'string' && raw.externalId.trim()
      ? raw.externalId.trim()
      : null;
  const department = extractDepartmentFromPayload(raw) ?? null;
  const active = parseScimBoolean(raw.active);
  return {
    externalIdpId,
    email,
    displayName,
    givenName,
    familyName,
    department,
    active,
  };
}

function applyUserPatchPathValue(
  updates: ScimUserPatchUpdates,
  op: string,
  path: string,
  value: unknown
): void {
  const lowerPath = path.trim().toLowerCase();
  if (lowerPath === 'active') {
    const parsed = parseScimBoolean(value);
    if (parsed !== undefined) updates.active = parsed;
    return;
  }
  if (lowerPath === 'displayname') {
    if (op !== 'remove' && typeof value === 'string' && value.trim()) {
      updates.displayName = value.trim();
    }
    return;
  }
  if (lowerPath === 'externalid') {
    if (op === 'remove' || value === null || value === '') {
      updates.externalIdpId = null;
    } else if (typeof value === 'string' && value.trim()) {
      updates.externalIdpId = value.trim();
    }
    return;
  }
  if (lowerPath === 'username') {
    const nextEmail = normalizeEmailString(value);
    if (nextEmail) updates.email = nextEmail;
    return;
  }
  if (lowerPath === 'emails' || lowerPath.startsWith('emails[')) {
    if (typeof value === 'string') {
      const nextEmail = normalizeEmailString(value);
      if (nextEmail) updates.email = nextEmail;
    } else if (Array.isArray(value)) {
      const nextEmail = extractEmailFromEmailsList(value);
      if (nextEmail) updates.email = nextEmail;
    } else if (isRecord(value)) {
      const nextEmail = normalizeEmailString(value.value);
      if (nextEmail) updates.email = nextEmail;
    }
    return;
  }
  if (
    lowerPath === ENTERPRISE_DEPT_COLON.toLowerCase() ||
    lowerPath === ENTERPRISE_DEPT_DOT.toLowerCase() ||
    lowerPath === 'department' ||
    lowerPath.endsWith(':department') ||
    lowerPath.endsWith('.department')
  ) {
    updates.department =
      op === 'remove' || value === null
        ? null
        : typeof value === 'string' && value.trim()
          ? value.trim()
          : null;
    return;
  }
  if (lowerPath === 'name') {
    if (op === 'remove' || value === null) {
      updates.givenName = null;
      updates.familyName = null;
      return;
    }
    if (isRecord(value)) {
      if ('givenName' in value) {
        updates.givenName = normalizeNamePart(value.givenName);
      }
      if ('familyName' in value) {
        updates.familyName = normalizeNamePart(value.familyName);
      }
      if (typeof value.formatted === 'string' && value.formatted.trim()) {
        updates.displayName = value.formatted.trim();
      }
    }
    return;
  }
  if (lowerPath === 'name.formatted' && op !== 'remove' && typeof value === 'string' && value.trim()) {
    updates.displayName = value.trim();
    return;
  }
  if (lowerPath === 'name.givenname') {
    updates.givenName = op === 'remove' || value === null ? null : normalizeNamePart(value);
    return;
  }
  if (lowerPath === 'name.familyname') {
    updates.familyName = op === 'remove' || value === null ? null : normalizeNamePart(value);
  }
}

export function parseScimUserPatch(raw: unknown): ScimUserPatchUpdates {
  if (!isRecord(raw) || !Array.isArray(raw.Operations)) {
    throw new Error('SCIM User PatchOp payload must contain an Operations array');
  }
  const updates: ScimUserPatchUpdates = {};

  for (const item of raw.Operations) {
    if (!isRecord(item)) continue;
    const op = typeof item.op === 'string' ? item.op.trim().toLowerCase() : 'replace';
    const path = typeof item.path === 'string' ? item.path.trim() : '';
    if (path) {
      applyUserPatchPathValue(updates, op, path, item.value);
      continue;
    }
    if (isRecord(item.value)) {
      const hasDisplayNameInOp =
        op !== 'remove' &&
        typeof item.value.displayName === 'string' &&
        item.value.displayName.trim().length > 0;
      for (const [key, val] of Object.entries(item.value)) {
        if (key === SCIM_ENTERPRISE_USER_SCHEMA && isRecord(val)) {
          if ('department' in val) {
            applyUserPatchPathValue(updates, op, 'department', val.department);
          }
          continue;
        }
        if (key === 'name' && isRecord(val)) {
          if (op === 'remove') {
            updates.givenName = null;
            updates.familyName = null;
            continue;
          }
          if ('givenName' in val) {
            updates.givenName = normalizeNamePart(val.givenName);
          }
          if ('familyName' in val) {
            updates.familyName = normalizeNamePart(val.familyName);
          }
          if (!hasDisplayNameInOp) {
            if (typeof val.formatted === 'string' && val.formatted.trim()) {
              updates.displayName = val.formatted.trim();
            } else {
              const combined = extractDisplayNameFromParts(val);
              if (combined) {
                updates.displayName = combined;
              }
            }
          }
          continue;
        }
        applyUserPatchPathValue(updates, op, key, val);
      }
    }
  }

  return updates;
}

export interface NormalizedScimGroupInput {
  displayName: string;
  externalIdpId: string | null;
  memberIds: string[];
}

export interface ScimGroupPatchUpdates {
  displayName?: string;
  externalIdpId?: string | null;
  replaceMembers?: string[];
  addMemberIds: string[];
  removeMemberIds: string[];
}

export function extractGroupMemberIds(rawValue: unknown): string[] {
  const entries = Array.isArray(rawValue) ? rawValue : rawValue ? [rawValue] : [];
  const ids: string[] = [];
  for (const entry of entries) {
    if (typeof entry === 'string' && entry.trim()) {
      ids.push(entry.trim());
    } else if (isRecord(entry) && typeof entry.value === 'string' && entry.value.trim()) {
      ids.push(entry.value.trim());
    }
  }
  return [...new Set(ids)];
}

export function normalizeScimGroupPayload(raw: unknown): NormalizedScimGroupInput {
  if (!isRecord(raw)) {
    throw new Error('SCIM Group payload must be a JSON object');
  }
  const displayName = typeof raw.displayName === 'string' ? raw.displayName.trim() : '';
  if (!displayName) {
    throw new Error('SCIM Group payload requires displayName');
  }
  const externalIdpId =
    typeof raw.externalId === 'string' && raw.externalId.trim()
      ? raw.externalId.trim()
      : null;
  return {
    displayName,
    externalIdpId,
    memberIds: extractGroupMemberIds(raw.members),
  };
}

export function parseScimGroupPatch(raw: unknown): ScimGroupPatchUpdates {
  if (!isRecord(raw) || !Array.isArray(raw.Operations)) {
    throw new Error('SCIM Group PatchOp payload must contain an Operations array');
  }
  let displayName: string | undefined;
  let externalIdpId: string | null | undefined;
  let replaceMembers: string[] | undefined;
  const addSet = new Set<string>();
  const removeSet = new Set<string>();

  for (const item of raw.Operations) {
    if (!isRecord(item)) continue;
    const op = typeof item.op === 'string' ? item.op.trim().toLowerCase() : 'replace';
    const path = typeof item.path === 'string' ? item.path.trim() : '';

    if (!path) {
      if (isRecord(item.value)) {
        if (typeof item.value.displayName === 'string' && item.value.displayName.trim()) {
          displayName = item.value.displayName.trim();
        }
        if ('externalId' in item.value) {
          externalIdpId =
            typeof item.value.externalId === 'string' && item.value.externalId.trim()
              ? item.value.externalId.trim()
              : null;
        }
        if ('members' in item.value) {
          const ids = extractGroupMemberIds(item.value.members);
          if (op === 'remove') {
            for (const id of ids) {
              removeSet.add(id);
              addSet.delete(id);
              if (replaceMembers) {
                replaceMembers = replaceMembers.filter((existing) => existing !== id);
              }
            }
          } else if (op === 'add') {
            for (const id of ids) {
              addSet.add(id);
              removeSet.delete(id);
              if (replaceMembers && !replaceMembers.includes(id)) {
                replaceMembers.push(id);
              }
            }
          } else {
            replaceMembers = ids;
            addSet.clear();
            removeSet.clear();
          }
        }
      }
      continue;
    }

    const lowerPath = path.toLowerCase();
    if (lowerPath === 'displayname' && op !== 'remove' && typeof item.value === 'string') {
      const trimmed = item.value.trim();
      if (trimmed) displayName = trimmed;
      continue;
    }
    if (lowerPath === 'externalid') {
      externalIdpId =
        op === 'remove' || typeof item.value !== 'string' || !item.value.trim()
          ? null
          : item.value.trim();
      continue;
    }
    const memberFilterMatch = path.match(
      /^members\[\s*value\s+eq\s+(?:"([^"]+)"|'([^']+)')\s*\]$/i
    );
    if (memberFilterMatch) {
      const targetUserId = (memberFilterMatch[1] ?? memberFilterMatch[2] ?? '').trim();
      if (targetUserId && op === 'remove') {
        removeSet.add(targetUserId);
        addSet.delete(targetUserId);
        if (replaceMembers) {
          replaceMembers = replaceMembers.filter((existing) => existing !== targetUserId);
        }
      } else if (targetUserId && (op === 'add' || op === 'replace')) {
        addSet.add(targetUserId);
        removeSet.delete(targetUserId);
        if (replaceMembers && !replaceMembers.includes(targetUserId)) {
          replaceMembers.push(targetUserId);
        }
      }
      continue;
    }
    if (lowerPath === 'members') {
      if (op === 'remove') {
        const ids = extractGroupMemberIds(item.value);
        if (ids.length === 0 && item.value === undefined) {
          replaceMembers = [];
          addSet.clear();
          removeSet.clear();
        } else {
          for (const id of ids) {
            removeSet.add(id);
            addSet.delete(id);
            if (replaceMembers) {
              replaceMembers = replaceMembers.filter((existing) => existing !== id);
            }
          }
        }
      } else if (op === 'add') {
        for (const id of extractGroupMemberIds(item.value)) {
          addSet.add(id);
          removeSet.delete(id);
          if (replaceMembers && !replaceMembers.includes(id)) {
            replaceMembers.push(id);
          }
        }
      } else if (op === 'replace') {
        replaceMembers = extractGroupMemberIds(item.value);
        addSet.clear();
        removeSet.clear();
      }
    }
  }

  return {
    ...(displayName !== undefined ? { displayName } : {}),
    ...(externalIdpId !== undefined ? { externalIdpId } : {}),
    ...(replaceMembers !== undefined ? { replaceMembers } : {}),
    addMemberIds: [...addSet],
    removeMemberIds: [...removeSet],
  };
}
