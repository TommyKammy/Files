import crypto from 'node:crypto';
import { authorize, type PrincipalSnapshot } from '@accesskit/core';
import { enforceRead, listPresenterOf } from '@accesskit/enforcement';
import {
  compileTenantAccessKitBundle,
  toPrincipalSnapshot,
} from '../security/accesskit-policy.js';
import type { FilesMcpConfig, McpAuditLogEntry } from './config.js';
import {
  FilesMcpError,
  OltpMcpHttpClient,
  type OltpPrincipalMeResponse,
} from './http-client.js';
import {
  ALLOWED_MCP_TOOL_NAMES,
  buildToolDefinitions,
  hasProhibitedKeyRecursive,
  validateFindFilesArgs,
  validateGetFileVersionArgs,
  validateListFileVersionsArgs,
  validateToolOutput,
  type AllowedMcpToolName,
  type JsonRpcId,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from './protocol.js';

export interface FilesMcpServerOptions {
  fetchImpl?: typeof fetch;
  onAuditLog?: (entry: McpAuditLogEntry) => void;
  now?: () => number;
}

export interface FilesMcpServer {
  handleMessage(raw: unknown): Promise<JsonRpcResponse | null>;
}

// P2-03 / R2-P2-04 / R3-P2-02: Catch underscore-adjacent fls_, quoted Bearer/Basic, and short valid Basic creds (e.g. Basic YTpi).
const SECRET_LEAK_RE =
  /(?:fls_[A-Za-z0-9_-]{12,}|X-Amz-Signature=|X-Amz-Credential=|Signature=|https?:\/\/[^\s"'<>]+\?[^\s"'<>]*X-Amz-|(?:^|[\s"'`=:])Bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:^|[\s"'`=:])Basic\s+[A-Za-z0-9+/=]{4,}|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})/i;
const SAFE_LOG_SEGMENT_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const CONTROL_CHAR_RE = /\p{Cc}/u;
const MAX_REQUEST_ID_BYTES = 128;
const MAX_DISCOVERY_RESPONSE_BYTES = 16 * 1024;
const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;
const SERVER_INFO = { name: 'files-readonly-mcp', version: '0.1.0' };

function assertNoSecretLeaks(serialized: string): void {
  if (SECRET_LEAK_RE.test(serialized)) {
    throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Output blocked by secret/URL safety guard');
  }
}

function assertNoSecretLeaksInValue(value: unknown, depth = 0): void {
  if (depth > 8 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    if (SECRET_LEAK_RE.test(value)) {
      throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Output blocked by secret/URL safety guard');
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertNoSecretLeaksInValue(item, depth + 1);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) {
      assertNoSecretLeaksInValue(v, depth + 1);
    }
  }
}

function sanitizeLogSegment(raw: string | undefined): string {
  if (!raw || !SAFE_LOG_SEGMENT_RE.test(raw) || SECRET_LEAK_RE.test(raw)) return 'redacted';
  return raw;
}

function finalizeToolResponse(
  mode: 'validate' | 'error',
  id: JsonRpcId,
  candidate: JsonRpcResponse,
  maxBytes: number,
  correlationId: string
): JsonRpcResponse {
  const wire = JSON.stringify(candidate);
  const exceedsBudget = Buffer.byteLength(wire, 'utf8') > maxBytes;
  const leaksSecret = SECRET_LEAK_RE.test(wire);
  if (!exceedsBudget && !leaksSecret) {
    return candidate;
  }
  if (mode === 'validate') {
    throw new FilesMcpError(
      'OUTPUT_POLICY_BLOCKED',
      leaksSecret
        ? 'Output blocked by secret/URL safety guard'
        : 'Serialized output exceeded maxOutputBytes budget'
    );
  }
  const compact: JsonRpcResponse = {
    jsonrpc: '2.0',
    id,
    result: toToolErrorResult(
      new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Tool response blocked by policy'),
      correlationId
    ),
  };
  if (Buffer.byteLength(JSON.stringify(compact), 'utf8') <= maxBytes) {
    return compact;
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32003, message: 'Output blocked' },
  };
}

function toJsonRpcError(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: Record<string, unknown>
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: data ? { code, message, data } : { code, message },
  };
}

function toToolErrorResult(err: FilesMcpError, correlationId: string) {
  return {
    isError: true,
    content: [
      {
        type: 'text',
        text: JSON.stringify({
          error: {
            category: err.category,
            message: err.message,
            retryable: err.retryable,
            ...(err.retryAfterSeconds !== null ? { retryAfterSeconds: err.retryAfterSeconds } : {}),
            correlationId,
          },
        }),
      },
    ],
  };
}

function toPrincipalSnapshotFromMe(me: OltpPrincipalMeResponse): PrincipalSnapshot {
  const role =
    me.user.role === 'sys_admin' || me.user.role === 'sec_admin' || me.user.role === 'member'
      ? me.user.role
      : 'member';
  return toPrincipalSnapshot(
    {
      id: me.user.id,
      tenantId: me.user.tenantId,
      role,
      userType: me.user.userType === 'guest' ? 'guest' : 'member',
      status: me.user.status === 'active' ? 'active' : 'suspended',
    },
    me.accessEpoch
  );
}

function formatPrincipalSummary(me: OltpPrincipalMeResponse | null): string {
  if (!me) return 'unauthenticated';
  const tenant = sanitizeLogSegment(me.user.tenantId);
  const userId = sanitizeLogSegment(me.user.id);
  const tokenPart = me.user.apiToken?.id ? `:token:${sanitizeLogSegment(me.user.apiToken.id)}` : '';
  return `${tenant}:${userId}${tokenPart}`;
}

type PendingAuditRequest = Parameters<OltpMcpHttpClient['auditAndVerifyDelivery']>[0];

export function createFilesMcpServer(
  config: FilesMcpConfig,
  options?: FilesMcpServerOptions
): FilesMcpServer {
  const http = new OltpMcpHttpClient(config, options?.fetchImpl);
  const nowFn = options?.now ?? (() => Date.now());
  const requestTimestamps: number[] = [];
  let handshakeStarted = false;
  let initialized = false;

  const emitLog = (entry: McpAuditLogEntry) => {
    if (options?.onAuditLog) {
      options.onAuditLog(entry);
    }
  };

  const checkRateLimit = () => {
    const now = nowFn();
    const cutoff = now - 60_000;
    while (requestTimestamps.length > 0 && requestTimestamps[0]! < cutoff) {
      requestTimestamps.shift();
    }
    if (requestTimestamps.length >= config.rateLimitPerMinute) {
      throw new FilesMcpError('RATE_LIMITED', 'MCP local rate limit exceeded', { retryable: false });
    }
    requestTimestamps.push(now);
  };

  const resolveLivePrincipal = async (
    correlationId: string,
    deadlineMs: number
  ): Promise<OltpPrincipalMeResponse> => {
    const me = await http.getPrincipal(correlationId, deadlineMs);
    if (!me?.user || me.user.status !== 'active') {
      throw new FilesMcpError('FORBIDDEN', 'Authenticated principal is inactive');
    }
    if (!me.user.apiToken?.id) {
      throw new FilesMcpError('FORBIDDEN', 'MCP adapter requires an API token principal');
    }
    if (config.expectedActorId && me.user.id !== config.expectedActorId) {
      throw new FilesMcpError('FORBIDDEN', 'API token principal does not match expectedActorId');
    }
    // R3-P1-03: Enforce host-owned synthetic tenant eligibility BEFORE any resource HTTP call.
    if (!me.mcpSyntheticEligible) {
      throw new FilesMcpError(
        'FORBIDDEN',
        'Tenant is not enabled for synthetic-only MCP delivery'
      );
    }
    return me;
  };

  const runTool = async (
    toolName: AllowedMcpToolName,
    rawArgs: unknown,
    correlationId: string,
    onPrincipalResolved: (me: OltpPrincipalMeResponse) => void
  ): Promise<{
    payload: Record<string, unknown>;
    resultCount: number;
    principal: OltpPrincipalMeResponse;
    auditRequest: PendingAuditRequest;
    deadlineMs: number;
  }> => {
    if (!config.enabled) {
      throw new FilesMcpError('MCP_DISABLED', 'Read-only MCP server is disabled');
    }
    if (!config.syntheticOnly) {
      throw new FilesMcpError(
        'FORBIDDEN',
        'MCP requires syntheticOnly=true until external AI egress policy integration is enabled'
      );
    }
    checkRateLimit();
    const deadlineMs = Date.now() + config.requestTimeoutMs;

    if (toolName === 'get_file_version') {
      const parsed = validateGetFileVersionArgs(rawArgs);
      if (!parsed.ok) {
        throw new FilesMcpError('INVALID_PARAMS', parsed.message);
      }
      const me = await resolveLivePrincipal(correlationId, deadlineMs);
      onPrincipalResolved(me);
      const bundle = compileTenantAccessKitBundle(me.user.tenantId);
      const principal = toPrincipalSnapshotFromMe(me);

      let loadOrFinalError: FilesMcpError | null = null;
      let loadedAccessEpoch = me.accessEpoch;
      let loadedCurrentVersionId: string | null = null;
      let refreshedAccessEpoch = me.accessEpoch;

      const enforced = await enforceRead({
        compiled: bundle.compiled,
        protection: bundle.mcpFileVersionReadProtection,
        resourceId: `${parsed.value.fileId}:${parsed.value.versionId}`,
        principal,
        expectedAccessEpoch: me.accessEpoch,
        load: async () => {
          let data;
          try {
            data = await http.getFileVersion(
              parsed.value.fileId,
              parsed.value.versionId,
              correlationId,
              deadlineMs
            );
          } catch (err) {
            if (err instanceof FilesMcpError) {
              loadOrFinalError = err;
              if (err.category === 'NOT_FOUND') return undefined;
            }
            throw err;
          }
          if (data.fileId !== parsed.value.fileId || data.version.versionId !== parsed.value.versionId) {
            loadOrFinalError = new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Malformed upstream response', {
              retryable: false,
            });
            return undefined;
          }
          if (data.accessEpoch !== me.accessEpoch) {
            loadOrFinalError = new FilesMcpError(
              'STALE_CONTEXT',
              'Authorization context changed before delivery'
            );
            return undefined;
          }
          loadedAccessEpoch = data.accessEpoch;
          loadedCurrentVersionId = data.currentVersionId;
          const values: Record<string, string | number | boolean | null> = {
            fileId: data.fileId,
            versionId: data.version.versionId,
            versionNum: data.version.versionNum,
            sizeBytes: data.version.sizeBytes,
            createdAt: data.version.createdAt,
            isCurrent: data.version.isCurrent,
            ...(data.version.mimeType !== null ? { mimeType: data.version.mimeType } : {}),
            classification: data.classification,
            sha256Status: data.version.sha256Status,
            ...(data.version.verifiedSha256 !== null
              ? { verifiedSha256: data.version.verifiedSha256 }
              : {}),
            retentionStatus: data.version.retention.status,
            ...(data.version.retention.retainUntil !== null
              ? { retainUntil: data.version.retention.retainUntil }
              : {}),
            ...(data.version.retention.policySource !== null
              ? { retentionPolicySource: data.version.retention.policySource }
              : {}),
            evaluatedAt: data.evaluatedAt,
            ...(config.allowDisplayName && typeof data.displayName === 'string'
              ? { displayName: data.displayName }
              : {}),
          };
          return {
            resource: {
              type: 'mcp_file_version_metadata',
              id: `${data.fileId}:${data.version.versionId}`,
              tenantId: me.user.tenantId,
              version: data.version.versionId,
              attributes: {
                classification: data.classification,
              },
            },
            values,
          };
        },
        refreshPrincipal: async () => {
          const refreshed = await resolveLivePrincipal(correlationId, deadlineMs);
          refreshedAccessEpoch = refreshed.accessEpoch;
          onPrincipalResolved(refreshed);
          const snap = toPrincipalSnapshotFromMe(refreshed);
          return { principal: snap, expectedAccessEpoch: refreshed.accessEpoch };
        },
        finalCheck: async () => {
          // Verify loaded epoch still matches the refreshed principal epoch inside enforceRead;
          // durable host audit-and-verify executes strictly AFTER output schema/secret/wire-budget checks.
          if (loadedAccessEpoch !== refreshedAccessEpoch) {
            loadOrFinalError = new FilesMcpError(
              'STALE_CONTEXT',
              'Authorization context changed before delivery'
            );
            return false;
          }
          return true;
        },
      });

      if (enforced.status !== 'deliver') {
        if (loadOrFinalError) throw loadOrFinalError;
        if (enforced.reasonCode === 'NOT_FOUND') {
          throw new FilesMcpError('NOT_FOUND', 'Version not found');
        }
        if (enforced.reasonCode === 'STALE_CONTEXT') {
          throw new FilesMcpError('STALE_CONTEXT', 'Authorization context changed before delivery');
        }
        throw new FilesMcpError('FORBIDDEN', `Read blocked by policy (${enforced.reasonCode})`);
      }

      const text = Buffer.from(enforced.response.copyBytes()).toString('utf8');
      assertNoSecretLeaks(text);
      const item = JSON.parse(text) as Record<string, unknown>;
      assertNoSecretLeaksInValue(item);
      return {
        principal: me,
        resultCount: 1,
        deadlineMs,
        auditRequest: {
          toolName: 'get_file_version',
          expectedAccessEpoch: loadedAccessEpoch,
          syntheticOnly: config.syntheticOnly,
          fileId: parsed.value.fileId,
          versionId: parsed.value.versionId,
          expectedCurrentVersionId: loadedCurrentVersionId,
          resultCount: 1,
        },
        payload: {
          untrustedExternalData: true,
          version: item,
        },
      };
    }

    if (!config.enableDiscoveryTools) {
      throw new FilesMcpError('INVALID_PARAMS', 'Unknown or disabled tool');
    }

    if (toolName === 'list_file_versions') {
      const parsed = validateListFileVersionsArgs(rawArgs, config);
      if (!parsed.ok) {
        throw new FilesMcpError('INVALID_PARAMS', parsed.message);
      }
      const me = await resolveLivePrincipal(correlationId, deadlineMs);
      onPrincipalResolved(me);
      const bundle = compileTenantAccessKitBundle(me.user.tenantId);
      const principal = toPrincipalSnapshotFromMe(me);
      const response = await http.listFileVersions(parsed.value, correlationId, deadlineMs);
      if (response.fileId !== parsed.value.fileId) {
        throw new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Malformed upstream response', {
          retryable: false,
        });
      }

      const presenter = listPresenterOf({
        protection: bundle.mcpVersionListReadProtection,
      });
      const versions: Record<string, unknown>[] = [];
      let totalBytes = 0;

      for (const row of response.versions.slice(0, parsed.value.limit)) {
        const decision = authorize(bundle.compiled, {
          principal,
          resource: {
            type: 'mcp_version_list_item',
            id: `${response.fileId}:${row.versionId}`,
            tenantId: me.user.tenantId,
            version: row.versionId,
            attributes: {},
          },
          action: 'mcp_version_list_read',
          expectedAccessEpoch: principal.accessEpoch,
        });
        if (decision.outcome !== 'allow') {
          throw new FilesMcpError('FORBIDDEN', `List blocked by policy (${decision.reasonCode})`);
        }
        const presented = await presenter.present({
          decision,
          source: {
            type: 'mcp_version_list_item',
            id: `${response.fileId}:${row.versionId}`,
            tenantId: me.user.tenantId,
            version: row.versionId,
            values: {
              versionId: row.versionId,
              versionNum: row.versionNum,
              sizeBytes: row.sizeBytes,
              createdAt: row.createdAt,
              isCurrent: row.isCurrent,
            },
          },
        });
        if (presented.status !== 'deliver') {
          throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', `Projection failed (${presented.reasonCode})`);
        }
        const rowBytes = presented.item.copyBytes();
        totalBytes += rowBytes.byteLength;
        if (totalBytes > config.maxOutputBytes) {
          throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Output exceeded maxOutputBytes budget');
        }
        const text = Buffer.from(rowBytes).toString('utf8');
        assertNoSecretLeaks(text);
        const parsedRow = JSON.parse(text) as Record<string, unknown>;
        assertNoSecretLeaksInValue(parsedRow);
        versions.push(parsedRow);
      }

      return {
        principal: me,
        resultCount: versions.length,
        deadlineMs,
        auditRequest: {
          toolName: 'list_file_versions',
          expectedAccessEpoch: response.accessEpoch,
          syntheticOnly: config.syntheticOnly,
          fileId: parsed.value.fileId,
          deliveredVersionIds: versions.map((v) => String(v.versionId)),
          expectedCurrentVersionId: response.currentVersionId,
          resultCount: versions.length,
        },
        payload: {
          fileId: response.fileId,
          currentVersion: response.currentVersion,
          currentVersionId: response.currentVersionId,
          evaluatedAt: response.evaluatedAt,
          versions,
          nextCursor: response.nextCursor,
        },
      };
    }

    // toolName === 'find_files'
    const parsed = validateFindFilesArgs(rawArgs, config);
    if (!parsed.ok) {
      throw new FilesMcpError('INVALID_PARAMS', parsed.message);
    }
    const alias = config.folderAliases[parsed.value.folderAlias]!;
    const me = await resolveLivePrincipal(correlationId, deadlineMs);
    onPrincipalResolved(me);
    const bundle = compileTenantAccessKitBundle(me.user.tenantId);
    const principal = toPrincipalSnapshotFromMe(me);
    const response = await http.findFiles(
      {
        folderId: alias.folderId,
        includeSubfolders: alias.includeSubfolders,
        nameQuery: parsed.value.nameQuery,
        updatedFrom: parsed.value.updatedFrom,
        updatedTo: parsed.value.updatedTo,
        limit: parsed.value.limit,
        cursor: parsed.value.cursor,
      },
      correlationId,
      deadlineMs
    );

    const presenter = listPresenterOf({
      protection: bundle.mcpFileListReadProtection,
    });
    const files: Record<string, unknown>[] = [];
    let totalBytes = 0;

    for (const row of response.items.slice(0, parsed.value.limit)) {
      const decision = authorize(bundle.compiled, {
        principal,
        resource: {
          type: 'mcp_file_list_item',
          id: row.id,
          tenantId: me.user.tenantId,
          version: row.currentVersionId ?? '1',
          attributes: {},
        },
        action: 'mcp_file_list_read',
        expectedAccessEpoch: principal.accessEpoch,
      });
      if (decision.outcome !== 'allow') {
        throw new FilesMcpError('FORBIDDEN', `List blocked by policy (${decision.reasonCode})`);
      }
      const values: Record<string, string | number | boolean | null> = {
        fileId: row.id,
        updatedAt: row.updatedAt,
        ...(row.currentVersionId !== null ? { currentVersionId: row.currentVersionId } : {}),
        ...(config.allowDisplayName ? { displayName: row.name } : {}),
      };
      const presented = await presenter.present({
        decision,
        source: {
          type: 'mcp_file_list_item',
          id: row.id,
          tenantId: me.user.tenantId,
          version: row.currentVersionId ?? '1',
          values,
        },
      });
      if (presented.status !== 'deliver') {
        throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', `Projection failed (${presented.reasonCode})`);
      }
      const rowBytes = presented.item.copyBytes();
      totalBytes += rowBytes.byteLength;
      if (totalBytes > config.maxOutputBytes) {
        throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Output exceeded maxOutputBytes budget');
      }
      const text = Buffer.from(rowBytes).toString('utf8');
      assertNoSecretLeaks(text);
      const parsedRow = JSON.parse(text) as Record<string, unknown>;
      assertNoSecretLeaksInValue(parsedRow);
      files.push(parsedRow);
    }

    return {
      principal: me,
      resultCount: files.length,
      deadlineMs,
      auditRequest: {
        toolName: 'find_files',
        expectedAccessEpoch: response.accessEpoch,
        syntheticOnly: config.syntheticOnly,
        folderId: alias.folderId,
        includeSubfolders: alias.includeSubfolders,
        deliveredFileIds: files.map((f) => String(f.fileId)),
        deliveredFileCurrentVersionIds: files.map((f) =>
          typeof f.currentVersionId === 'string' ? f.currentVersionId : null
        ),
        resultCount: files.length,
      },
      payload: {
        untrustedExternalData: true,
        folderAlias: parsed.value.folderAlias,
        files,
        nextCursor: response.nextCursor,
      },
    };
  };

  return {
    async handleMessage(raw: unknown): Promise<JsonRpcResponse | null> {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return toJsonRpcError(null, -32600, 'Invalid Request');
      }
      const record = raw as Record<string, unknown>;
      const hasId = Object.prototype.hasOwnProperty.call(record, 'id');
      let id: JsonRpcId = null;
      if (hasId) {
        const rawId = record.id;
        // R2-P3-01 / R3-P2-02 / R3-P2-06: Reject null, floats, control chars, secret-shaped IDs,
        // and any string ID whose JSON-serialized representation exceeds 128 bytes.
        const isValidStringId =
          typeof rawId === 'string' &&
          rawId.length > 0 &&
          !CONTROL_CHAR_RE.test(rawId) &&
          !SECRET_LEAK_RE.test(rawId) &&
          Buffer.byteLength(JSON.stringify(rawId), 'utf8') <= MAX_REQUEST_ID_BYTES;
        const isValidIntId = typeof rawId === 'number' && Number.isSafeInteger(rawId);
        if (!isValidStringId && !isValidIntId) {
          return toJsonRpcError(null, -32600, 'Invalid Request: invalid id');
        }
        id = rawId;
      }
      if (record.jsonrpc !== '2.0' || typeof record.method !== 'string') {
        return hasId ? toJsonRpcError(id, -32600, 'Invalid Request') : null;
      }
      const req = record as unknown as JsonRpcRequest;

      // JSON-RPC 2.0: notifications (messages without `id`) MUST NOT produce a response.
      if (!hasId) {
        if (req.method === 'notifications/initialized' && handshakeStarted) {
          initialized = true;
        }
        return null;
      }

      if (req.method === 'initialize') {
        if (handshakeStarted || initialized) {
          return toJsonRpcError(id, -32600, 'Invalid Request: already initialized');
        }
        const requested =
          req.params && typeof req.params.protocolVersion === 'string'
            ? req.params.protocolVersion
            : SUPPORTED_PROTOCOL_VERSIONS[0];
        const negotiated = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
          ? requested
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        handshakeStarted = true;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: negotiated,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: SERVER_INFO,
          },
        };
      }

      if (req.method === 'ping') {
        return { jsonrpc: '2.0', id, result: {} };
      }

      if (req.method === 'tools/list') {
        if (!config.enabled) {
          return toJsonRpcError(id, -32001, 'Read-only MCP server is disabled', {
            category: 'MCP_DISABLED',
          });
        }
        if (!initialized) {
          return toJsonRpcError(id, -32002, 'Server not initialized');
        }
        const listResponse: JsonRpcResponse = {
          jsonrpc: '2.0',
          id,
          result: {
            tools: buildToolDefinitions(config),
          },
        };
        if (Buffer.byteLength(JSON.stringify(listResponse), 'utf8') > MAX_DISCOVERY_RESPONSE_BYTES) {
          return toJsonRpcError(id, -32003, 'Tool discovery response exceeds byte limit');
        }
        return listResponse;
      }

      if (req.method === 'tools/call') {
        if (!config.enabled) {
          return {
            jsonrpc: '2.0',
            id,
            result: toToolErrorResult(
              new FilesMcpError('MCP_DISABLED', 'Read-only MCP server is disabled'),
              crypto.randomUUID()
            ),
          };
        }
        if (!initialized) {
          return toJsonRpcError(id, -32002, 'Server not initialized');
        }
        const params =
          req.params && typeof req.params === 'object' && !Array.isArray(req.params)
            ? (req.params as { name?: unknown; arguments?: unknown })
            : null;
        if (!params || typeof params.name !== 'string') {
          return toJsonRpcError(id, -32602, 'Invalid params: tool name is required');
        }
        const rawToolName = params.name;
        const safeLogToolName = ALLOWED_MCP_TOOL_NAMES.has(rawToolName as AllowedMcpToolName)
          ? rawToolName
          : 'unknown_tool';
        const correlationId = crypto.randomUUID();
        const startMs = nowFn();
        let resolvedPrincipal: OltpPrincipalMeResponse | null = null;

        try {
          if (!ALLOWED_MCP_TOOL_NAMES.has(rawToolName as AllowedMcpToolName)) {
            throw new FilesMcpError('INVALID_PARAMS', 'Unknown or disabled tool');
          }
          const toolName = rawToolName as AllowedMcpToolName;
          const { payload, resultCount, principal, auditRequest, deadlineMs } = await runTool(
            toolName,
            params.arguments ?? {},
            correlationId,
            (me) => {
              resolvedPrincipal = me;
            }
          );
          if (hasProhibitedKeyRecursive(payload) || !validateToolOutput(toolName, payload)) {
            throw new FilesMcpError('OUTPUT_POLICY_BLOCKED', 'Output failed schema validation');
          }
          assertNoSecretLeaksInValue(payload);
          const serialized = JSON.stringify(payload);
          const resultEnvelope = {
            content: [{ type: 'text', text: serialized }],
            structuredContent: payload,
          };
          const fullResponse: JsonRpcResponse = {
            jsonrpc: '2.0',
            id,
            result: resultEnvelope,
          };
          // R4-P3-02: Validate wire budget & secret guard via shared finalizeToolResponse BEFORE audit POST.
          const finalizedSuccess = finalizeToolResponse(
            'validate',
            id,
            fullResponse,
            config.maxOutputBytes,
            correlationId
          );

          // R2-P1-03 / R2-P2-07: Only record durable allowed audit AFTER schema/secret/wire-budget pass,
          // and confirm the host acknowledged the exact expected accessEpoch.
          const ack = await http.auditAndVerifyDelivery(auditRequest, correlationId, deadlineMs);
          if (ack.accessEpoch !== auditRequest.expectedAccessEpoch) {
            throw new FilesMcpError(
              'STALE_CONTEXT',
              'Authorization context changed before delivery'
            );
          }

          emitLog({
            timestamp: new Date(nowFn()).toISOString(),
            toolName: safeLogToolName,
            principalSummary: formatPrincipalSummary(principal),
            correlationId,
            outcome: 'ok',
            resultCount,
            durationMs: Math.max(0, nowFn() - startMs),
            errorCategory: null,
          });
          return finalizedSuccess;
        } catch (err) {
          const mcpErr =
            err instanceof FilesMcpError
              ? err
              : new FilesMcpError('TRANSIENT_UNAVAILABLE', 'Unexpected MCP adapter error', {
                  retryable: false,
                });
          emitLog({
            timestamp: new Date(nowFn()).toISOString(),
            toolName: safeLogToolName,
            principalSummary: formatPrincipalSummary(resolvedPrincipal),
            correlationId,
            outcome: 'error',
            resultCount: 0,
            durationMs: Math.max(0, nowFn() - startMs),
            errorCategory: mcpErr.category,
          });
          const errResult = toToolErrorResult(mcpErr, correlationId);
          return finalizeToolResponse(
            'error',
            id,
            { jsonrpc: '2.0', id, result: errResult },
            config.maxOutputBytes,
            correlationId
          );
        }
      }

      return toJsonRpcError(id, -32601, 'Method not found');
    },
  };
}
