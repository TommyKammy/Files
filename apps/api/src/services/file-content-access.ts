import type { AuthUser, ClassificationLabel } from '../types/api';
import type { OidcEnv } from '../types/oidc';
import { buildAuditLogStmt } from './audit';
import {
  canContentEngineExtract,
  ContentEngineError,
  getContentEngineClient,
  resolveContentEngineDlpProfile,
  type DlpAction,
  type DlpPatternType,
  type DlpRuleSpec,
  type InspectionProfile,
} from './content-engine-client';
import {
  buildMatchedDlpStatements,
  DLP_MAX_SCAN_UTF8_BYTES,
  partitionDlpRulesForEngine,
  scanLegacyCustomPattern,
  truncateUtf8ToMaxBytes,
} from './dlp-scanner';
import { resolveTargetAccess, type TargetMetadata } from './authorization';
import { can } from './capabilities';
import {
  issueSignedStorageUrl,
  issueSingleUsePreviewUrl,
  resolveSafeDisposition,
} from './storage-url-provider';

export type ContentIntent = 'preview' | 'download';

export function contentIntentFromQuery(raw: string | undefined): ContentIntent {
  return raw === 'download' ? 'download' : 'preview';
}

export interface ContentAccessContext {
  /** Historical version being accessed; omitted for the current version. */
  versionId?: string;
}

export type ContentAccessResult =
  | { ok: true; access: TargetMetadata }
  | { ok: false; status: 403 | 404; body: { error: string } };

/**
 * Resolve the file and enforce the intent-specific RBAC role shared by the
 * current-version and historical-version `content-url` endpoints.
 */
export async function authorizeFileContentAccess(
  db: D1Database,
  user: Pick<AuthUser, 'id' | 'tenantId' | 'email' | 'ipAddress'>,
  fileId: string,
  intent: ContentIntent,
  ctx: ContentAccessContext = {}
): Promise<ContentAccessResult> {
  const access = await resolveTargetAccess(db, user, 'file', fileId);
  if (!access || access.deletedAt !== null || access.uploadState !== 'active') {
    return { ok: false, status: 404, body: { error: 'File not found' } };
  }

  const requiredCapability = intent === 'download' ? 'item.download' : 'item.preview';
  if (!can(access.capabilities, requiredCapability)) {
    const nowIso = new Date().toISOString();
    await buildAuditLogStmt(db, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: user.ipAddress,
      action: 'file.content_access_denied',
      targetType: 'file',
      targetId: fileId,
      classificationSnapshot: access.classification,
      status: 'blocked',
      metadata: {
        intent,
        effectiveRole: access.effectiveRole,
        ...(ctx.versionId ? { versionId: ctx.versionId } : {}),
      },
      nowIso,
    }).run();
    return { ok: false, status: 403, body: { error: 'Forbidden' } };
  }

  return { ok: true, access };
}

export interface FileContentDeliveryInput {
  env: OidcEnv;
  user: AuthUser;
  fileId: string;
  intent: ContentIntent;
  /** `null` signs the file's current version; otherwise signs the given historical version. */
  versionId: string | null;
  /** Preview-only roles (no `item.download`) are always watermarked. */
  forceWatermark?: boolean;
  /** When explicitly false, previews use the single-use Worker stream. */
  canDownload?: boolean;
  /** Fail closed before issuing a URL if DLP inspection escalates classification to `confidential`. */
  blockIfConfidentialAfterDlp?: boolean;
  /** Require watermarking when post-DLP effective classification is `confidential`. */
  watermarkIfConfidential?: boolean;
}

export interface FileContentDeliveryBody {
  url: string;
  expiresAt: string;
  disposition: 'inline' | 'attachment';
  requireWatermark: boolean;
  watermarkText: string | null;
  versionId?: string;
  versionNum?: number;
}

export type FileContentDeliveryResult =
  | { ok: true; body: FileContentDeliveryBody; effectiveClassification: ClassificationLabel }
  | {
      ok: false;
      status: 400 | 403 | 404 | 409 | 413 | 422 | 500 | 502 | 503 | 504;
      body: { error: string; code?: string };
    };

interface ContentTargetRow {
  name: string;
  file_mime_type: string;
  classification: ClassificationLabel;
  version_id: string | null;
  version_num: number | null;
  version_mime_type: string | null;
  r2_object_key: string | null;
  require_wm: number;
}

/**
 * Sign a short-lived GET URL for the selected version and append the matching
 * DLP audit entry. Historical versions reuse the file-level classification and
 * tenant watermark policy so preview/download constraints stay identical to
 * `GET /api/files/:id/content-url`.
 */
interface DeliveryDlpRuleRow {
  id: string;
  name: string;
  pattern_type: DlpPatternType;
  custom_pattern: string | null;
  action: DlpAction;
}

export const DELIVERY_EXTRACT_MAX_CHARS = 1_000_000;
export const DELIVERY_EXTRACT_MAX_BYTES = 20 * 1024 * 1024;

export interface DeliveryDlpActor {
  id: string | null;
  email: string | null;
  ipAddress: string;
}

export type DeliveryDlpOutcome =
  | {
      ok: true;
      classification: ClassificationLabel;
      dlpProfile: InspectionProfile;
      dlpDegraded: boolean;
      dlpErrorCode?: string;
      inspectedEtag?: string;
    }
  | {
      ok: false;
      status: 400 | 403 | 404 | 409 | 413 | 422 | 500 | 502 | 503 | 504;
      body: { error: string; code?: string };
    };

export async function loadEnabledDlpRulesForTenant(
  db: D1Database,
  tenantId: string
): Promise<DlpRuleSpec[]> {
  const rulesRes = await db
    .prepare(
      `SELECT id, name, pattern_type, custom_pattern, action
         FROM dlp_rules WHERE tenant_id = ? AND enabled = 1`
    )
    .bind(tenantId)
    .all<DeliveryDlpRuleRow>();

  return rulesRes.results.map((r) => ({
    ruleId: r.id,
    ruleName: r.name,
    patternType: r.pattern_type,
    ...(r.pattern_type === 'custom_regex' && r.custom_pattern
      ? { customPattern: r.custom_pattern }
      : {}),
    action: r.action,
  }));
}

async function recordDeliveryDlpBlocked(input: {
  env: OidcEnv;
  tenantId: string;
  actor: DeliveryDlpActor;
  fileId: string;
  intent: ContentIntent | 'zip';
  profile: InspectionProfile;
  classification: ClassificationLabel;
  errorCode: string;
  reason: string;
  status: 400 | 403 | 404 | 409 | 413 | 422 | 500 | 502 | 503 | 504;
  message: string;
  nowIso: string;
}): Promise<DeliveryDlpOutcome> {
  const { env, tenantId, actor, fileId, intent, profile, classification, errorCode, reason, status, message, nowIso } =
    input;
  await env.DB.batch([
    buildAuditLogStmt(env.DB, {
      tenantId,
      actorId: actor.id,
      actorEmail: actor.email,
      actorIp: actor.ipAddress,
      action: 'file.content_delivery_blocked',
      targetType: 'file',
      targetId: fileId,
      classificationSnapshot: classification,
      status: 'blocked',
      metadata: { intent, profile, reason, errorCode },
      nowIso,
    }),
  ]);
  return { ok: false, status, body: { error: message, code: errorCode } };
}

/**
 * Inspect already-buffered file bytes (or enforce format/size limits prior to reading R2)
 * using the same fail-closed required DLP semantics across single-file and ZIP delivery paths.
 */
export async function inspectBufferedDeliveryContentWithDlp(input: {
  env: OidcEnv;
  tenantId: string;
  actor: DeliveryDlpActor;
  fileId: string;
  intent: ContentIntent | 'zip';
  fileName: string;
  contentType: string;
  classification: ClassificationLabel;
  profile: InspectionProfile;
  nowIso: string;
  bytes?: Uint8Array | null;
  knownByteLength?: number | null;
  rules?: DlpRuleSpec[];
}): Promise<DeliveryDlpOutcome> {
  const {
    env,
    tenantId,
    actor,
    fileId,
    intent,
    fileName,
    contentType,
    classification,
    profile,
    nowIso,
    bytes,
    knownByteLength,
    rules,
  } = input;

  if (profile === 'not-required') {
    return { ok: true, classification, dlpProfile: profile, dlpDegraded: false };
  }

  const recordBlocked = (
    errorCode: string,
    reason: string,
    status: 400 | 403 | 404 | 409 | 413 | 422 | 500 | 502 | 503 | 504,
    message: string
  ) =>
    recordDeliveryDlpBlocked({
      env,
      tenantId,
      actor,
      fileId,
      intent,
      profile,
      classification,
      errorCode,
      reason,
      status,
      message,
      nowIso,
    });

  try {
    const client = getContentEngineClient(env);
    const ruleSpecs = rules ?? (await loadEnabledDlpRulesForTenant(env.DB, tenantId));

    let scanBody = '';
    let extractionDegradedCode: string | undefined;

    if (!canContentEngineExtract(contentType, fileName)) {
      if (profile === 'required') {
        return await recordBlocked(
          'UNSUPPORTED_FORMAT',
          'unsupported_extract_format',
          422,
          'File format is not supported for required DLP content extraction'
        );
      }
      extractionDegradedCode = 'UNSUPPORTED_FORMAT';
    } else {
      const effectiveSize = bytes ? bytes.byteLength : knownByteLength ?? 0;
      if (effectiveSize > DELIVERY_EXTRACT_MAX_BYTES) {
        throw new ContentEngineError(
          'LIMIT_EXCEEDED',
          413,
          'file exceeds content engine extraction size limit'
        );
      }
      if (!bytes) {
        throw new ContentEngineError(
          'UNAVAILABLE',
          503,
          'file bytes were not available for extraction'
        );
      }

      if (bytes.byteLength === 0) {
        scanBody = '';
      } else {
        const extracted = await client.extractText({
          tenantId,
          operationId: crypto.randomUUID(),
          mimeType: contentType,
          fileName,
          maxOutputChars: DELIVERY_EXTRACT_MAX_CHARS,
          bytes,
        });
        if (extracted.truncated) {
          if (profile === 'required') {
            throw new ContentEngineError(
              'LIMIT_EXCEEDED',
              413,
              'extracted text exceeds required DLP inspection character limit'
            );
          }
          extractionDegradedCode = 'LIMIT_EXCEEDED';
        }
        scanBody = extracted.excerpt;
      }
    }

    const rawScanText = scanBody ? `${fileName}\n${scanBody}` : fileName;
    let scanText = rawScanText;
    if (profile === 'advisory') {
      const bounded = truncateUtf8ToMaxBytes(rawScanText, DLP_MAX_SCAN_UTF8_BYTES);
      if (bounded.truncated) {
        scanText = bounded.text;
        extractionDegradedCode = 'LIMIT_EXCEEDED';
      }
    }
    const { engineRules, legacyZeroLengthRules } = partitionDlpRulesForEngine(ruleSpecs, scanText);

    const scanRes = await client.scanDlp({
      tenantId,
      operationId: crypto.randomUUID(),
      classification,
      profile,
      text: scanText,
      rules: engineRules,
    });

    if (
      profile === 'required' &&
      (scanRes.outcome === 'blocked' || scanRes.outcome === 'uninspected')
    ) {
      return await recordBlocked(
        'DLP_BLOCKED',
        `dlp_outcome_${scanRes.outcome}`,
        403,
        'Content delivery blocked by DLP policy'
      );
    }

    const combinedFindings = scanRes.findings.map((f) => ({
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      patternType: f.patternType,
      action: f.action,
      matchCount: f.matchCount,
    }));
    for (const legacyRule of legacyZeroLengthRules) {
      if (!legacyRule.customPattern) continue;
      const matchCount = scanLegacyCustomPattern(legacyRule.customPattern, scanText);
      if (matchCount > 0) {
        combinedFindings.push({
          ruleId: legacyRule.ruleId,
          ruleName: legacyRule.ruleName,
          patternType: legacyRule.patternType,
          action: legacyRule.action,
          matchCount,
        });
      }
    }

    let effectiveClassification = classification;
    if (combinedFindings.length > 0) {
      const built = await buildMatchedDlpStatements(
        env.DB,
        tenantId,
        { fileId, actorId: actor.id },
        combinedFindings,
        nowIso,
        actor.ipAddress
      );
      if (built.stmts.length > 0) {
        await env.DB.batch(built.stmts);
      }
      if (scanRes.outcome === 'escalate' || built.escalated) {
        effectiveClassification = 'confidential';
      }
    } else if (scanRes.outcome === 'escalate') {
      effectiveClassification = 'confidential';
    }

    return {
      ok: true,
      classification: effectiveClassification,
      dlpProfile: profile,
      dlpDegraded: Boolean(extractionDegradedCode),
      ...(extractionDegradedCode ? { dlpErrorCode: extractionDegradedCode } : {}),
    };
  } catch (err) {
    const normalized =
      err instanceof ContentEngineError
        ? err
        : new ContentEngineError('UNAVAILABLE', 503, 'content engine inspection failed', {
            retryable: true,
          });

    if (profile === 'required') {
      return await recordBlocked(
        normalized.code,
        'content_engine_required_failure',
        normalized.status,
        normalized.message
      );
    }

    return {
      ok: true,
      classification,
      dlpProfile: profile,
      dlpDegraded: true,
      dlpErrorCode: normalized.code,
    };
  }
}

export async function inspectStorageObjectForDeliveryDlp(input: {
  env: OidcEnv;
  tenantId: string;
  actor: DeliveryDlpActor;
  fileId: string;
  intent: ContentIntent;
  objectKey: string;
  fileName: string;
  contentType: string;
  classification: ClassificationLabel;
  profile: InspectionProfile;
  nowIso: string;
}): Promise<DeliveryDlpOutcome> {
  const {
    env,
    tenantId,
    actor,
    fileId,
    intent,
    objectKey,
    fileName,
    contentType,
    classification,
    profile,
    nowIso,
  } = input;

  if (profile === 'not-required') {
    return { ok: true, classification, dlpProfile: profile, dlpDegraded: false };
  }

  let objBytes: Uint8Array | null = null;
  let knownByteLength: number | null = null;
  let inspectedEtag: string | undefined;

  if (canContentEngineExtract(contentType, fileName)) {
    const head = await env.BUCKET.head(objectKey);
    if (!head) {
      if (profile === 'required') {
        return { ok: false, status: 404, body: { error: 'File content object not found' } };
      }
      return {
        ok: true,
        classification,
        dlpProfile: profile,
        dlpDegraded: true,
        dlpErrorCode: 'OBJECT_MISSING',
      };
    }

    knownByteLength = head.size;
    inspectedEtag = head.etag;
    if (head.size <= DELIVERY_EXTRACT_MAX_BYTES) {
      if (head.size === 0) {
        objBytes = new Uint8Array(0);
      } else {
        const obj = await env.BUCKET.get(objectKey, {
          range: { offset: 0, length: DELIVERY_EXTRACT_MAX_BYTES + 1 },
        });
        if (!obj) {
          if (profile === 'required') {
            return { ok: false, status: 404, body: { error: 'File content object not found' } };
          }
          return {
            ok: true,
            classification,
            dlpProfile: profile,
            dlpDegraded: true,
            dlpErrorCode: 'OBJECT_MISSING',
          };
        }
        if (profile === 'required' && head.etag && obj.etag && head.etag !== obj.etag) {
          return recordDeliveryDlpBlocked({
            env,
            tenantId,
            actor,
            fileId,
            intent,
            profile,
            classification,
            errorCode: 'OBJECT_MODIFIED_AFTER_INSPECTION',
            reason: 'object_etag_changed_during_read',
            status: 409,
            message: 'File content changed during required security inspection',
            nowIso,
          });
        }
        inspectedEtag = obj.etag || head.etag;
        objBytes = new Uint8Array(await obj.arrayBuffer());
        knownByteLength = objBytes.byteLength;
      }
    }
  }

  const outcome = await inspectBufferedDeliveryContentWithDlp({
    env,
    tenantId,
    actor,
    fileId,
    intent,
    fileName,
    contentType,
    classification,
    profile,
    nowIso,
    bytes: objBytes,
    knownByteLength,
  });
  if (!outcome.ok) {
    return outcome;
  }
  return {
    ...outcome,
    ...(inspectedEtag ? { inspectedEtag } : {}),
  };
}

async function inspectDeliveryContentWithDlp(input: {
  env: OidcEnv;
  user: AuthUser;
  fileId: string;
  intent: ContentIntent;
  objectKey: string;
  fileName: string;
  contentType: string;
  classification: ClassificationLabel;
  profile: InspectionProfile;
  nowIso: string;
}): Promise<DeliveryDlpOutcome> {
  return inspectStorageObjectForDeliveryDlp({
    ...input,
    tenantId: input.user.tenantId,
    actor: input.user,
  });
}

export async function deliverFileContent(
  input: FileContentDeliveryInput
): Promise<FileContentDeliveryResult> {
  const {
    env,
    user,
    fileId,
    intent,
    versionId,
    forceWatermark = false,
    canDownload = true,
    blockIfConfidentialAfterDlp = false,
    watermarkIfConfidential = false,
  } = input;

  const nowIso = new Date().toISOString();
  let dlpProfile: InspectionProfile;
  try {
    dlpProfile = resolveContentEngineDlpProfile(
      env.CONTENT_ENGINE_DLP_PROFILE,
      'not-required'
    );
  } catch (err) {
    const normalized =
      err instanceof ContentEngineError
        ? err
        : new ContentEngineError('INVALID_CONFIG', 500, 'invalid DLP profile configuration');
    await env.DB.batch([
      buildAuditLogStmt(env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'file.content_delivery_blocked',
        targetType: 'file',
        targetId: fileId,
        status: 'blocked',
        metadata: { intent, reason: 'dlp_invalid_config', errorCode: normalized.code },
        nowIso,
      }),
    ]);
    return {
      ok: false,
      status: normalized.status,
      body: { error: normalized.message, code: normalized.code },
    };
  }

  const row = await env.DB.prepare(
    `SELECT fl.name,
            fl.mime_type AS file_mime_type,
            fl.classification,
            fv.id AS version_id,
            fv.version_num,
            fv.mime_type AS version_mime_type,
            fv.r2_object_key,
            COALESCE(tp.require_watermark_confidential, 1) AS require_wm
       FROM files fl
       LEFT JOIN file_versions fv
         ON fv.tenant_id = fl.tenant_id
        AND fv.id = COALESCE(?, fl.current_version_id)
       LEFT JOIN tenant_policies tp ON tp.tenant_id = fl.tenant_id
      WHERE fl.tenant_id = ? AND fl.id = ?`
  )
    .bind(versionId, user.tenantId, fileId)
    .first<ContentTargetRow>();

  if (!row || !row.version_id || !row.r2_object_key) {
    return { ok: false, status: 404, body: { error: 'File version not found' } };
  }

  const isHistorical = versionId !== null;
  const contentType = isHistorical
    ? row.version_mime_type ?? row.file_mime_type
    : row.file_mime_type;

  const dlpCheck = await inspectDeliveryContentWithDlp({
    env,
    user,
    fileId,
    intent,
    objectKey: row.r2_object_key,
    fileName: row.name,
    contentType,
    classification: row.classification,
    profile: dlpProfile,
    nowIso,
  });
  if (!dlpCheck.ok) {
    return dlpCheck;
  }

  if (blockIfConfidentialAfterDlp && dlpCheck.classification === 'confidential') {
    await env.DB.batch([
      buildAuditLogStmt(env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'file.content_delivery_blocked',
        targetType: 'file',
        targetId: fileId,
        classificationSnapshot: dlpCheck.classification,
        status: 'blocked',
        metadata: {
          intent,
          profile: dlpCheck.dlpProfile,
          reason: 'post_dlp_confidential_blocked',
          errorCode: 'CONFIDENTIAL_INSPECT_DISABLED',
        },
        nowIso,
      }),
    ]);
    return {
      ok: false,
      status: 403,
      body: {
        error: '機密区分のファイルは管理者検査ポリシーによりブロックされました',
        code: 'CONFIDENTIAL_INSPECT_DISABLED',
      },
    };
  }

  const disposition = resolveSafeDisposition(
    intent === 'download' ? 'attachment' : 'inline',
    row.name,
    contentType
  );

  const requireWatermark =
    forceWatermark ||
    ((watermarkIfConfidential || row.require_wm === 1) &&
      dlpCheck.classification === 'confidential');

  if (dlpProfile === 'required' && !dlpCheck.inspectedEtag) {
    await env.DB.batch([
      buildAuditLogStmt(env.DB, {
        tenantId: user.tenantId,
        actorId: user.id,
        actorEmail: user.email,
        actorIp: user.ipAddress,
        action: 'file.content_delivery_blocked',
        targetType: 'file',
        targetId: fileId,
        classificationSnapshot: dlpCheck.classification,
        status: 'blocked',
        metadata: {
          intent,
          profile: dlpCheck.dlpProfile,
          reason: 'missing_inspected_object_etag',
          errorCode: 'UNAVAILABLE',
        },
        nowIso,
      }),
    ]);
    return {
      ok: false,
      status: 503,
      body: {
        error: 'Unable to bind inspected object identity for required delivery',
        code: 'UNAVAILABLE',
      },
    };
  }

  const expectedEtag = dlpProfile === 'required' ? dlpCheck.inspectedEtag : undefined;
  const previewStreamOnly =
    intent === 'preview' &&
    (forceWatermark ||
      (watermarkIfConfidential && dlpCheck.classification === 'confidential') ||
      !canDownload);
  const useEtagBoundPreviewStream =
    previewStreamOnly || (Boolean(expectedEtag) && env.STORAGE_MODE === 's3_presigned');
  const signedGet = useEtagBoundPreviewStream
    ? await issueSingleUsePreviewUrl(env, env.DB, {
        objectKey: row.r2_object_key,
        tenantId: user.tenantId,
        disposition,
        filename: row.name,
        contentType,
        expectedEtag,
      })
    : await issueSignedStorageUrl(env, {
        method: 'GET',
        objectKey: row.r2_object_key,
        tenantId: user.tenantId,
        expiresInSeconds: 300,
        disposition,
        filename: row.name,
        contentType,
        expectedEtag,
      });

  await env.DB.batch([
    buildAuditLogStmt(env.DB, {
      tenantId: user.tenantId,
      actorId: user.id,
      actorEmail: user.email,
      actorIp: user.ipAddress,
      action: isHistorical
        ? intent === 'download'
          ? 'file.version.download'
          : 'file.version.preview'
        : intent === 'download'
          ? 'file.download'
          : 'file.preview',
      targetType: 'file',
      targetId: fileId,
      classificationSnapshot: dlpCheck.classification,
      metadata: {
        ...(isHistorical
          ? {
              fileId,
              versionId: row.version_id,
              versionNum: row.version_num,
            }
          : {}),
        disposition,
        requireWatermark,
        previewStream: previewStreamOnly,
        ...(dlpProfile !== 'not-required'
          ? {
              dlpProfile: dlpCheck.dlpProfile,
              dlpDegraded: dlpCheck.dlpDegraded,
              ...(dlpCheck.dlpErrorCode ? { dlpErrorCode: dlpCheck.dlpErrorCode } : {}),
            }
          : {}),
      },
      nowIso,
    }),
  ]);

  return {
    ok: true,
    effectiveClassification: dlpCheck.classification,
    body: {
      url: signedGet.url,
      expiresAt: signedGet.expiresAt,
      disposition,
      requireWatermark,
      watermarkText: requireWatermark ? `${user.email} • ${nowIso}` : null,
      ...(isHistorical
        ? { versionId: row.version_id, versionNum: row.version_num ?? undefined }
        : {}),
    },
  };
}
