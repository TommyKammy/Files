import crypto from 'node:crypto';
import type { PgBoss } from 'pg-boss';
import { sql, type Transaction } from 'kysely';
import type { OltpDatabase } from '../db/types.js';
import { can, isTenantAdmin, type ClassificationLabel } from '../domain/capabilities.js';
import {
  DEFAULT_DELIVERY_TICKET_TTL_SECONDS,
  MAX_DELIVERY_TICKET_TTL_SECONDS,
  signDeliveryTicket,
  type DeliveryIntent,
} from '../domain/data-plane-ticket.js';
import { AuditCapacityExceededError } from '../observability/audit-types.js';
import {
  enqueueOutboxEvent,
  recordAuditLog,
  type AuditScopeSnapshot,
  type OutboxCapacityPolicy,
} from '../outbox/outbox-service.js';
import { validateTargetId } from '../security/denial-audit.js';
import {
  readDbClockTimestampInTx,
  resolveAuthzEpoch,
  resolveTargetAccess,
  type OltpAuthUser,
} from './authorization-repository.js';
import { verifyApiTokenLiveInTx } from './api-token-repository.js';
import { OltpDomainError } from './folder-repository.js';

export type GatewayInspectionProfile = 'not-required' | 'advisory' | 'required';

export interface GatewayDlpRuleSpec {
  ruleId: string;
  ruleName: string;
  patternType:
    | 'builtin_credit_card'
    | 'builtin_mynumber'
    | 'builtin_email_bulk'
    | 'custom_regex';
  customPattern?: string | null;
  action: 'alert' | 'escalate_confidential';
}

export interface IssuedDeliveryTicketResult {
  ticket: string;
  jti: string;
  expiresAt: string;
  gatewayUrl: string;
  fileId: string;
  fileVersion: string;
  intent: DeliveryIntent;
  authzEpoch: string;
}

export interface DeliveryDeniedResult {
  denied: true;
  status: 403 | 404 | 409;
  code: string;
  message: string;
  auditRecorded?: true;
}

export interface ReauthzAllowedDecision {
  allowed: true;
  tenantId: string;
  fileId: string;
  fileVersion: string;
  pinnedVersionId: string | null;
  fileName: string;
  mimeType: string;
  classification: ClassificationLabel;
  objectKey: string;
  expectedSha256: string;
  expectedSizeBytes: number;
  inspectionProfile: GatewayInspectionProfile;
  dlpRules: GatewayDlpRuleSpec[];
  watermarkRequired: boolean;
  watermarkText: string | null;
}

export interface ReauthzDeniedDecision {
  allowed: false;
  status: 403 | 404 | 409 | 422;
  code: string;
  message: string;
}

function scopeForFile(
  tenantId: string,
  fileId: string,
  actorId: string,
  classification?: ClassificationLabel
): AuditScopeSnapshot {
  return {
    tenantId,
    targetType: 'file',
    targetId: fileId,
    actorId,
    ...(classification ? { classification } : {}),
    capturedAt: new Date().toISOString(),
  };
}

async function isFileQuarantinedInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string
): Promise<boolean> {
  const row = await tx
    .selectFrom('file_tags')
    .select('tag')
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('tag', '=', 'quarantined')
    .executeTakeFirst();
  return Boolean(row);
}

async function isShareGrantValidInTx(
  tx: Transaction<OltpDatabase>,
  tenantId: string,
  fileId: string,
  shareGrantId: string,
  now: Date
): Promise<boolean> {
  const grant = await tx
    .selectFrom('file_share_grants')
    .select(['id', 'revoked_at', 'expires_at'])
    .where('tenant_id', '=', tenantId)
    .where('file_id', '=', fileId)
    .where('id', '=', shareGrantId)
    .executeTakeFirst();
  if (!grant || grant.revoked_at !== null) {
    return false;
  }
  if (grant.expires_at && grant.expires_at.getTime() <= now.getTime()) {
    return false;
  }
  return true;
}

function buildBuiltinDlpRules(): GatewayDlpRuleSpec[] {
  return [
    {
      ruleId: 'builtin-credit-card',
      ruleName: 'Credit Card (Luhn)',
      patternType: 'builtin_credit_card',
      action: 'escalate_confidential',
    },
    {
      ruleId: 'builtin-mynumber',
      ruleName: 'MyNumber (Mod-11)',
      patternType: 'builtin_mynumber',
      action: 'escalate_confidential',
    },
    {
      ruleId: 'builtin-email-bulk',
      ruleName: 'Bulk Email Addresses',
      patternType: 'builtin_email_bulk',
      action: 'alert',
    },
  ];
}

export async function issueDeliveryTicket(
  tx: Transaction<OltpDatabase>,
  user: OltpAuthUser,
  input: {
    fileId: string;
    versionId?: string;
    intent: DeliveryIntent;
    shareGrantId?: string;
    ttlSeconds?: number;
    gatewayBaseUrl: string;
    ticketSecret: string;
    actorIp?: string;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<IssuedDeliveryTicketResult | DeliveryDeniedResult> {
  const now = await readDbClockTimestampInTx(tx);
  const requiredCap = input.intent === 'download' ? 'item.download' : 'item.preview';

  const fileRow = await tx
    .selectFrom('files')
    .select(['id', 'folder_id', 'version', 'classification', 'deleted_at', 'upload_state'])
    .where('tenant_id', '=', user.tenantId)
    .where('id', '=', input.fileId)
    .executeTakeFirst();
  if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }

  let effectiveUser: OltpAuthUser = user;
  if (user.apiToken) {
    const liveToken = await verifyApiTokenLiveInTx(tx, {
      tenantId: user.tenantId,
      tokenId: user.apiToken.id,
      userId: user.id,
      requiredScope: 'files:content:read',
      folderId: fileRow.folder_id,
      lockMode: 'share',
    });
    if (!liveToken.ok) {
      if (liveToken.code === 'TOKEN_FOLDER_OUT_OF_SCOPE') {
        throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
      }
      return {
        denied: true,
        status: liveToken.status === 401 ? 403 : (liveToken.status as 403 | 404),
        code: liveToken.code,
        message: liveToken.message,
      };
    }
    effectiveUser = { ...user, apiToken: liveToken.token };
  }

  const access = await resolveTargetAccess(tx, effectiveUser, 'file', input.fileId, {
    asOf: now,
  });
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active' ||
    access.accessMode === null
  ) {
    throw new OltpDomainError('FILE_NOT_FOUND', 404, 'File not found');
  }

  const ticketTargetIds = [
    ...new Set(
      [input.fileId, input.versionId, input.shareGrantId]
        .map((v) => validateTargetId(v))
        .filter((v): v is string => v !== null)
    ),
  ];
  const safeShareGrantId = validateTargetId(input.shareGrantId);

  if (access.accessMode !== 'full' || !can(access.capabilities, requiredCap)) {
    const scopeSnapshot = scopeForFile(user.tenantId, input.fileId, user.id, access.classification);
    await sql`SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: crypto.randomUUID(),
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'delivery.ticket.denied',
        targetType: 'file',
        targetId: input.fileId,
        status: 'blocked',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          intent: input.intent,
          reason: `missing_${requiredCap}`,
          targetIds: ticketTargetIds,
        },
      });
      await sql`RELEASE SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FORBIDDEN',
      message: `Forbidden: ${requiredCap} capability required`,
      auditRecorded: true,
    };
  }

  const quarantined = await isFileQuarantinedInTx(tx, user.tenantId, input.fileId);
  if (
    quarantined &&
    (input.intent === 'download' ||
      input.shareGrantId ||
      Boolean(effectiveUser.apiToken) ||
      !isTenantAdmin(effectiveUser))
  ) {
    const scopeSnapshot = scopeForFile(user.tenantId, input.fileId, user.id, access.classification);
    await sql`SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
    try {
      await recordAuditLog(tx, {
        tenantId: user.tenantId,
        operationId: crypto.randomUUID(),
        actorId: user.id,
        actorEmail: user.email,
        actorIp: input.actorIp,
        action: 'delivery.ticket.denied',
        targetType: 'file',
        targetId: input.fileId,
        status: 'blocked',
        scopeSnapshot,
        correlationId: input.correlationId ?? null,
        metadata: {
          intent: input.intent,
          reason: 'file_quarantined',
          targetIds: ticketTargetIds,
        },
      });
      await sql`RELEASE SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
    } catch (err) {
      await sql`ROLLBACK TO SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
      if (err instanceof AuditCapacityExceededError) throw err;
      input.onAuditFailure?.();
    }
    return {
      denied: true,
      status: 403,
      code: 'FILE_QUARANTINED',
      message: 'File is quarantined and cannot be delivered',
      auditRecorded: true,
    };
  }

  if (input.shareGrantId) {
    const validGrant = await isShareGrantValidInTx(
      tx,
      user.tenantId,
      input.fileId,
      input.shareGrantId,
      now
    );
    if (!validGrant) {
      const scopeSnapshot = scopeForFile(user.tenantId, input.fileId, user.id, access.classification);
      await sql`SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
      try {
        await recordAuditLog(tx, {
          tenantId: user.tenantId,
          operationId: crypto.randomUUID(),
          actorId: user.id,
          actorEmail: user.email,
          actorIp: input.actorIp,
          action: 'delivery.ticket.denied',
          targetType: 'file',
          targetId: input.fileId,
          status: 'blocked',
          scopeSnapshot,
          correlationId: input.correlationId ?? null,
          metadata: {
            intent: input.intent,
            ...(safeShareGrantId ? { shareGrantId: safeShareGrantId } : {}),
            reason: 'share_grant_revoked',
            targetIds: ticketTargetIds,
          },
        });
        await sql`RELEASE SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
      } catch (err) {
        await sql`ROLLBACK TO SAVEPOINT delivery_deny_audit`.execute(tx).catch(() => undefined);
        if (err instanceof AuditCapacityExceededError) throw err;
        input.onAuditFailure?.();
      }
      return {
        denied: true,
        status: 403,
        code: 'SHARE_GRANT_REVOKED',
        message: 'Share grant is invalid, expired, or revoked',
        auditRecorded: true,
      };
    }
  }

  const objRow = input.versionId
    ? await tx
        .selectFrom('file_objects')
        .select(['version_id', 'file_version', 'object_key', 'content_sha256', 'size_bytes'])
        .where('tenant_id', '=', user.tenantId)
        .where('file_id', '=', input.fileId)
        .where('version_id', '=', input.versionId)
        .executeTakeFirst()
    : await tx
        .selectFrom('file_objects')
        .select(['version_id', 'file_version', 'object_key', 'content_sha256', 'size_bytes'])
        .where('tenant_id', '=', user.tenantId)
        .where('file_id', '=', input.fileId)
        .where('file_version', '=', String(fileRow.version))
        .executeTakeFirst();
  if (!objRow) {
    throw new OltpDomainError(
      input.versionId ? 'FILE_VERSION_NOT_FOUND' : 'FILE_OBJECT_NOT_FOUND',
      404,
      input.versionId
        ? 'File version not found'
        : `No stored object registered for file version ${String(fileRow.version)}`
    );
  }
  const fileVersion = String(objRow.file_version);
  const pinnedVersionId = input.versionId ? objRow.version_id : undefined;

  const authzEpoch = await resolveAuthzEpoch(tx, user.tenantId, user.id, { asOf: now });
  const ttl = Math.min(
    Math.max(input.ttlSeconds ?? DEFAULT_DELIVERY_TICKET_TTL_SECONDS, 1),
    MAX_DELIVERY_TICKET_TTL_SECONDS
  );
  const expUnixSecs = Math.floor(now.getTime() / 1000) + ttl;
  const jti = crypto.randomUUID();

  const ticket = signDeliveryTicket(
    {
      v: 1,
      jti,
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      fileId: input.fileId,
      fileVersion,
      authzEpoch,
      intent: input.intent,
      ...(input.shareGrantId ? { shareGrantId: input.shareGrantId } : {}),
      ...(user.apiToken ? { apiTokenId: user.apiToken.id } : {}),
      ...(pinnedVersionId ? { pinnedVersionId } : {}),
      exp: expUnixSecs,
    },
    input.ticketSecret
  );

  const operationId = crypto.randomUUID();
  const scopeSnapshot = scopeForFile(user.tenantId, input.fileId, user.id, fileRow.classification);
  await recordAuditLog(tx, {
    tenantId: user.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    actorIp: input.actorIp,
    action: 'delivery.ticket.issued',
    targetType: 'file',
    targetId: input.fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      jti,
      intent: input.intent,
      fileVersion,
      ...(pinnedVersionId ? { pinnedVersionId } : {}),
      authzEpoch,
      expiresAt: new Date(expUnixSecs * 1000).toISOString(),
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: user.tenantId,
      operationId,
      eventType: 'delivery.ticket.issued',
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        fileId: input.fileId,
        fileVersion,
        ...(pinnedVersionId ? { pinnedVersionId } : {}),
        intent: input.intent,
        status: 'allowed',
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  const base = input.gatewayBaseUrl.replace(/\/+$/, '');
  return {
    ticket,
    jti,
    expiresAt: new Date(expUnixSecs * 1000).toISOString(),
    gatewayUrl: `${base}/v1/delivery`,
    fileId: input.fileId,
    fileVersion,
    intent: input.intent,
    authzEpoch,
  };
}

export async function reauthorizeDelivery(
  tx: Transaction<OltpDatabase>,
  input: {
    ticketJti: string;
    tenantId: string;
    actorId: string;
    fileId: string;
    fileVersion: string;
    authzEpoch: string;
    intent: DeliveryIntent;
    shareGrantId?: string | null;
    apiTokenId?: string | null;
    pinnedVersionId?: string | null;
    correlationId?: string;
    auditCapacityPolicy?: Partial<OutboxCapacityPolicy>;
    onAuditFailure?: () => void;
  },
  boss?: PgBoss
): Promise<ReauthzAllowedDecision | ReauthzDeniedDecision> {
  const now = await readDbClockTimestampInTx(tx);
  const deny = async (
    status: 403 | 404 | 409 | 422,
    code: string,
    message: string,
    actorEmail?: string,
    classification?: ClassificationLabel
  ): Promise<ReauthzDeniedDecision> => {
    const scopeSnapshot = scopeForFile(input.tenantId, input.fileId, input.actorId, classification);
    await recordAuditLog(tx, {
      tenantId: input.tenantId,
      operationId: crypto.randomUUID(),
      actorId: input.actorId,
      actorEmail: actorEmail ?? null,
      action: 'delivery.reauthz.denied',
      targetType: 'file',
      targetId: input.fileId,
      status: 'blocked',
      scopeSnapshot,
      correlationId: input.correlationId ?? null,
      metadata: {
        jti: input.ticketJti,
        intent: input.intent,
        code,
      },
    });
    return { allowed: false, status, code, message };
  };

  const userRow = await tx
    .selectFrom('users')
    .select(['id', 'tenant_id', 'email', 'role', 'user_type', 'status'])
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', input.actorId)
    .executeTakeFirst();
  if (!userRow || userRow.status !== 'active') {
    return deny(403, 'USER_INACTIVE', 'User is inactive or does not exist');
  }

  const user: OltpAuthUser = {
    id: userRow.id,
    tenantId: userRow.tenant_id,
    email: userRow.email,
    role: userRow.role,
    userType: userRow.user_type,
    status: userRow.status,
  };

  const liveEpoch = await resolveAuthzEpoch(tx, input.tenantId, user.id, { asOf: now });
  if (liveEpoch !== input.authzEpoch) {
    return deny(
      409,
      'AUTHZ_EPOCH_STALE',
      'Authorization generation changed since ticket issuance',
      user.email
    );
  }

  const fileRow = await tx
    .selectFrom('files')
    .select([
      'id',
      'folder_id',
      'name',
      'mime_type',
      'classification',
      'version',
      'deleted_at',
      'upload_state',
    ])
    .where('tenant_id', '=', input.tenantId)
    .where('id', '=', input.fileId)
    .executeTakeFirst();
  if (!fileRow || fileRow.deleted_at !== null || fileRow.upload_state !== 'active') {
    return deny(404, 'FILE_NOT_FOUND', 'File not found or deleted', user.email);
  }

  let effectiveUser: OltpAuthUser = user;
  if (input.apiTokenId) {
    const liveToken = await verifyApiTokenLiveInTx(tx, {
      tenantId: input.tenantId,
      tokenId: input.apiTokenId,
      userId: user.id,
      requiredScope: 'files:content:read',
      folderId: fileRow.folder_id,
      lockMode: 'share',
    });
    if (!liveToken.ok) {
      return deny(
        403,
        'TOKEN_REVOKED_OR_OUT_OF_SCOPE',
        liveToken.message,
        user.email,
        fileRow.classification
      );
    }
    effectiveUser = { ...user, apiToken: liveToken.token };
  }

  if (!input.pinnedVersionId && String(fileRow.version) !== String(input.fileVersion)) {
    return deny(
      409,
      'FILE_VERSION_MISMATCH',
      'File version changed since ticket issuance',
      user.email,
      fileRow.classification
    );
  }

  const access = await resolveTargetAccess(tx, effectiveUser, 'file', input.fileId, {
    asOf: now,
  });
  const requiredCap = input.intent === 'download' ? 'item.download' : 'item.preview';
  if (
    !access ||
    !access.exists ||
    access.deletedAt !== null ||
    access.uploadState !== 'active' ||
    access.accessMode !== 'full' ||
    !can(access.capabilities, requiredCap)
  ) {
    return deny(
      403,
      'FORBIDDEN',
      `Forbidden: ${requiredCap} capability revoked or missing`,
      user.email,
      fileRow.classification
    );
  }

  const quarantined = await isFileQuarantinedInTx(tx, input.tenantId, input.fileId);
  if (
    quarantined &&
    (input.intent === 'download' ||
      input.shareGrantId ||
      Boolean(input.apiTokenId) ||
      !isTenantAdmin(user))
  ) {
    return deny(
      403,
      'FILE_QUARANTINED',
      'File is quarantined and cannot be delivered',
      user.email,
      fileRow.classification
    );
  }

  if (input.shareGrantId) {
    const validGrant = await isShareGrantValidInTx(
      tx,
      input.tenantId,
      input.fileId,
      input.shareGrantId,
      now
    );
    if (!validGrant) {
      return deny(
        403,
        'SHARE_GRANT_REVOKED',
        'Share grant is invalid, expired, or revoked',
        user.email,
        fileRow.classification
      );
    }
  }

  const objRow = input.pinnedVersionId
    ? await tx
        .selectFrom('file_objects')
        .select(['object_key', 'content_sha256', 'size_bytes', 'mime_type'])
        .where('tenant_id', '=', input.tenantId)
        .where('file_id', '=', input.fileId)
        .where('file_version', '=', String(input.fileVersion))
        .where('version_id', '=', input.pinnedVersionId)
        .executeTakeFirst()
    : await tx
        .selectFrom('file_objects')
        .select(['object_key', 'content_sha256', 'size_bytes', 'mime_type'])
        .where('tenant_id', '=', input.tenantId)
        .where('file_id', '=', input.fileId)
        .where('file_version', '=', String(fileRow.version))
        .executeTakeFirst();
  if (!objRow) {
    return deny(
      404,
      input.pinnedVersionId ? 'FILE_VERSION_NOT_FOUND' : 'FILE_OBJECT_NOT_FOUND',
      input.pinnedVersionId
        ? 'File version not found'
        : 'No stored object registered for requested file version',
      user.email,
      fileRow.classification
    );
  }

  const policyRow = await tx
    .selectFrom('tenant_policies')
    .select(['require_watermark_confidential'])
    .where('tenant_id', '=', input.tenantId)
    .executeTakeFirst();
  const requireWatermarkConfidential = policyRow?.require_watermark_confidential ?? true;

  const activeDlpRows = await tx
    .selectFrom('dlp_rules')
    .select(['id', 'name', 'pattern', 'action'])
    .where('tenant_id', '=', input.tenantId)
    .where('enabled', '=', true)
    .where('deleted_at', 'is', null)
    .execute();

  const hasBlockingCustomRule = activeDlpRows.some(
    (r) => r.action === 'block' || r.action === 'quarantine'
  );
  const inspectionProfile: GatewayInspectionProfile =
    fileRow.classification === 'confidential' || hasBlockingCustomRule
      ? 'required'
      : activeDlpRows.length > 0
        ? 'advisory'
        : 'not-required';

  const dlpRules: GatewayDlpRuleSpec[] = [];
  if (inspectionProfile !== 'not-required') {
    dlpRules.push(...buildBuiltinDlpRules());
    for (const rule of activeDlpRows) {
      const pattern = rule.pattern;
      const isBlocking = rule.action === 'block' || rule.action === 'quarantine';
      if (pattern.trim().length === 0 || pattern.length > 120) {
        if (isBlocking) {
          return deny(
            422,
            'UNSUPPORTED_DLP_RULE',
            'Active blocking DLP rule cannot be enforced by gateway',
            user.email,
            fileRow.classification
          );
        }
        continue;
      }
      dlpRules.push({
        ruleId: rule.id,
        ruleName: rule.name,
        patternType: 'custom_regex',
        customPattern: pattern,
        action: isBlocking ? 'escalate_confidential' : 'alert',
      });
    }
  }

  const canDownload = can(access.capabilities, 'item.download');
  const watermarkRequired =
    (input.intent === 'preview' && !canDownload) ||
    (requireWatermarkConfidential && fileRow.classification === 'confidential');
  const watermarkText = watermarkRequired
    ? `${user.email} | ${fileRow.classification.toUpperCase()} | ${now.toISOString()}`
    : null;

  const operationId = crypto.randomUUID();
  const scopeSnapshot = scopeForFile(
    input.tenantId,
    input.fileId,
    user.id,
    fileRow.classification
  );
  const eventType = 'delivery.reauthz.approved';

  const effectiveFileVersion = input.pinnedVersionId
    ? String(input.fileVersion)
    : String(fileRow.version);

  await recordAuditLog(tx, {
    tenantId: input.tenantId,
    operationId,
    actorId: user.id,
    actorEmail: user.email,
    action: 'delivery.reauthz.allowed',
    targetType: 'file',
    targetId: input.fileId,
    status: 'allowed',
    scopeSnapshot,
    correlationId: input.correlationId ?? null,
    metadata: {
      jti: input.ticketJti,
      intent: input.intent,
      fileVersion: effectiveFileVersion,
      ...(input.pinnedVersionId ? { pinnedVersionId: input.pinnedVersionId } : {}),
      inspectionProfile,
      watermarkRequired,
    },
  });
  await enqueueOutboxEvent(
    tx,
    {
      tenantId: input.tenantId,
      operationId,
      eventType,
      sink: 'retraced',
      scopeSnapshot,
      payload: {
        actorId: user.id,
        fileId: input.fileId,
        fileVersion: effectiveFileVersion,
        ...(input.pinnedVersionId ? { pinnedVersionId: input.pinnedVersionId } : {}),
        intent: input.intent,
        stage: 'pre_delivery_reauthz',
        status: 'approved',
      },
    },
    boss,
    { capacityPolicy: input.auditCapacityPolicy }
  );

  return {
    allowed: true,
    tenantId: input.tenantId,
    fileId: input.fileId,
    fileVersion: effectiveFileVersion,
    pinnedVersionId: input.pinnedVersionId ?? null,
    fileName: fileRow.name,
    mimeType: objRow.mime_type || fileRow.mime_type,
    classification: fileRow.classification,
    objectKey: objRow.object_key,
    expectedSha256: objRow.content_sha256,
    expectedSizeBytes: Number.parseInt(String(objRow.size_bytes), 10) || 0,
    inspectionProfile,
    dlpRules,
    watermarkRequired,
    watermarkText,
  };
}
