import crypto from 'node:crypto';
import { authorize } from '@accesskit/core';
import { protectRead } from '@accesskit/protector-json';
import { describe, expect, it } from 'vitest';
import { resolveApiTokenRouteRequirement } from '../../src/domain/api-tokens.js';
import {
  signDeliveryTicket,
  verifyDeliveryTicket,
} from '../../src/domain/data-plane-ticket.js';
import {
  buildConflictRenamedFileName,
  computeUploadOperationFingerprint,
  normalizeExpectedBaseVersionId,
  normalizeExpectedSha256,
  normalizeRequestedClassification,
  normalizeUploadOperationId,
  resolveEffectiveClassification,
} from '../../src/domain/upload-operations.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import {
  normalizeHttpRoute,
  sanitizeTelemetryAttributes,
} from '../../src/observability/telemetry-sanitizer.js';
import {
  compileTenantAccessKitBundle,
  toPrincipalSnapshot,
} from '../../src/security/accesskit-policy.js';
import { projectUploadOperationDto } from '../../src/repositories/upload-operation-repository.js';

describe('Issue #2: Upload operations domain, AccessKit protector-json, ticket pinning, and observability', () => {
  it('normalizes operationId, sha256, baseVersionId, and classification strictly', () => {
    const validUuid = '11111111-2222-4333-8444-555555555555';
    expect(normalizeUploadOperationId(`  ${validUuid.toUpperCase()}  `)).toEqual({
      ok: true,
      value: validUuid,
    });
    expect(normalizeUploadOperationId('not-a-uuid')).toMatchObject({
      ok: false,
      code: 'INVALID_OPERATION_ID',
    });

    const sha = 'A'.repeat(64);
    expect(normalizeExpectedSha256(sha)).toEqual({ ok: true, value: 'a'.repeat(64) });
    expect(normalizeExpectedSha256('abc')).toMatchObject({ ok: false, code: 'INVALID_SHA256' });

    expect(normalizeExpectedBaseVersionId('ver-123')).toEqual({ ok: true, value: 'ver-123' });
    expect(normalizeExpectedBaseVersionId('bad\nver')).toMatchObject({
      ok: false,
      code: 'INVALID_BASE_VERSION_ID',
    });

    expect(normalizeRequestedClassification(undefined)).toEqual({ ok: true, value: null });
    expect(normalizeRequestedClassification('confidential')).toEqual({
      ok: true,
      value: 'confidential',
    });
    expect(normalizeRequestedClassification('top-secret')).toMatchObject({
      ok: false,
      code: 'INVALID_CLASSIFICATION',
    });
  });

  it('enforces classification floor (never silently downgrades below parent folder)', () => {
    expect(resolveEffectiveClassification('confidential', 'public')).toBe('confidential');
    expect(resolveEffectiveClassification('internal', 'confidential')).toBe('confidential');
    expect(resolveEffectiveClassification('internal', null)).toBe('internal');
    expect(resolveEffectiveClassification('public', 'unset')).toBe('public');

    // Codex P2 5046635046: long extension conflict-rename stays strictly <= 255 chars
    const longExtName = `a.${'x'.repeat(253)}`;
    expect(longExtName.length).toBe(255);
    const renamed = buildConflictRenamedFileName(longExtName);
    expect(renamed.length).toBeLessThanOrEqual(255);
    expect(renamed).toMatch(/^a-[0-9a-f]{6}\.x+$/);
  });

  it('computes deterministic fingerprints sensitive to payload changes', () => {
    const base = {
      folderId: 'folder-1',
      targetFileId: null,
      fileName: 'report.pdf',
      sizeBytes: 1024,
      mimeType: 'application/pdf',
      classification: 'internal' as const,
      conflictPolicy: 'fail' as const,
      expectedBaseVersionId: null,
      expectedSha256: 'a'.repeat(64),
    };
    const fp1 = computeUploadOperationFingerprint(base);
    const fpUpperSha = computeUploadOperationFingerprint({
      ...base,
      expectedSha256: 'A'.repeat(64),
    });
    expect(fpUpperSha).toBe(fp1);

    expect(computeUploadOperationFingerprint({ ...base, sizeBytes: 1025 })).not.toBe(fp1);
    expect(computeUploadOperationFingerprint({ ...base, fileName: 'other.pdf' })).not.toBe(fp1);
    expect(
      computeUploadOperationFingerprint({ ...base, conflictPolicy: 'new_version' })
    ).not.toBe(fp1);
    expect(
      computeUploadOperationFingerprint({ ...base, classification: 'confidential' })
    ).not.toBe(fp1);
    expect(
      computeUploadOperationFingerprint({ ...base, expectedBaseVersionId: 'v-1' })
    ).not.toBe(fp1);
  });

  it('enforces AccessKit v0.1.0 owner-only upload_operation read and strips prohibited fields', () => {
    const tenantId = 'tenant-ak-op';
    const bundle = compileTenantAccessKitBundle(tenantId);
    const epoch = '1:1';

    const owner = toPrincipalSnapshot(
      {
        id: 'owner-1',
        tenantId,
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      epoch
    );
    const admin = toPrincipalSnapshot(
      {
        id: 'admin-1',
        tenantId,
        role: 'sys_admin',
        userType: 'member',
        status: 'active',
      },
      epoch
    );
    const peer = toPrincipalSnapshot(
      {
        id: 'peer-1',
        tenantId,
        role: 'member',
        userType: 'member',
        status: 'active',
      },
      epoch
    );

    const resource = {
      type: 'upload_operation',
      id: 'op-row-1',
      tenantId,
      version: '1',
      attributes: {
        ownerId: 'owner-1',
        status: 'completed',
      },
    };

    const ownerDecision = authorize(bundle.compiled, {
      principal: owner,
      resource,
      action: 'upload_operation_read',
      expectedAccessEpoch: epoch,
    });
    expect(ownerDecision.outcome).toBe('allow');

    // Even sys_admin cannot read another actor's upload_operation
    const adminDecision = authorize(bundle.compiled, {
      principal: admin,
      resource,
      action: 'upload_operation_read',
      expectedAccessEpoch: epoch,
    });
    expect(adminDecision.outcome).not.toBe('allow');

    const peerDecision = authorize(bundle.compiled, {
      principal: peer,
      resource,
      action: 'upload_operation_read',
      expectedAccessEpoch: epoch,
    });
    expect(peerDecision.outcome).not.toBe('allow');

    // protector-json hard-prohibits signedUrl and objectKey
    const protectedRes = protectRead(bundle.uploadOperationReadProtection, ownerDecision, {
      type: 'upload_operation',
      id: 'op-row-1',
      tenantId,
      version: '1',
      values: {
        id: 'op-row-1',
        operationId: '11111111-2222-4333-8444-555555555555',
        actorId: 'owner-1',
        folderId: 'folder-1',
        fileName: 'report.pdf',
        mimeType: 'application/pdf',
        sizeBytes: '42',
        conflictPolicy: 'fail',
        expectedBaseVersionId: '',
        expectedSha256: 'a'.repeat(64),
        sessionId: 'sess-1',
        status: 'completed',
        retryable: false,
        failureCode: '',
        fileId: 'file-1',
        versionId: 'ver-1',
        versionNum: '1',
        sha256: 'a'.repeat(64),
        committedSizeBytes: '42',
        classification: 'internal',
        completedAt: '2026-12-24T00:00:00.000Z',
        expiresAt: '2026-12-24T00:15:00.000Z',
        retentionUntil: '2026-12-31T00:00:00.000Z',
        createdAt: '2026-12-24T00:00:00.000Z',
        updatedAt: '2026-12-24T00:00:00.000Z',
        signedUrl: 'https://storage.internal/secret?sig=abc',
        objectKey: 'tenant/blob/secret',
      },
    });
    expect(protectedRes.status).toBe('protected');
    if (protectedRes.status === 'protected') {
      const json = JSON.parse(
        Buffer.from(protectedRes.response.copyBytes()).toString('utf8')
      ) as Record<string, unknown>;
      expect(json.signedUrl).toBeUndefined();
      expect(json.objectKey).toBeUndefined();
      expect(json.operationId).toBe('11111111-2222-4333-8444-555555555555');
    }
  });

  it('signs and verifies pinnedVersionId in delivery tickets and rejects tampering', () => {
    const secret = 'issue2-ticket-secret-must-be-at-least-32-bytes!';
    const pinnedVersionId = crypto.randomUUID();
    const ticket = signDeliveryTicket(
      {
        v: 1,
        jti: crypto.randomUUID(),
        tenantId: 't1',
        actorId: 'u1',
        actorEmail: 'u1@example.com',
        fileId: 'f1',
        fileVersion: '1',
        pinnedVersionId,
        authzEpoch: '1:1',
        intent: 'download',
        exp: Math.floor(Date.now() / 1000) + 60,
      },
      secret
    );

    const verified = verifyDeliveryTicket(ticket, secret);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.payload.pinnedVersionId).toBe(pinnedVersionId);
    }

    // Tamper payload bytes -> rejected
    const [prefix, payloadB64, sigB64] = ticket.split('.');
    const decoded = JSON.parse(Buffer.from(payloadB64!, 'base64url').toString('utf8'));
    decoded.pinnedVersionId = crypto.randomUUID();
    const tampered = `${prefix}.${Buffer.from(JSON.stringify(decoded)).toString('base64url')}.${sigB64}`;
    expect(verifyDeliveryTicket(tampered, secret).ok).toBe(false);
  });

  it('registers route scope matrix, telemetry normalizers, and Retraced CRUD mappings', () => {
    expect(
      resolveApiTokenRouteRequirement('GET', '/api/upload-operations/abc-123')
    ).toMatchObject({
      routeTemplate: '/api/upload-operations/:operationId',
      anyOf: ['files:create', 'files:version:create'],
    });
    expect(
      resolveApiTokenRouteRequirement('GET', '/v1/oltp/upload-operations/abc-123')
    ).toMatchObject({
      routeTemplate: '/v1/oltp/upload-operations/:operationId',
      anyOf: ['files:create', 'files:version:create'],
    });
    expect(
      resolveApiTokenRouteRequirement('GET', '/api/files/f1/versions/v1/content')
    ).toMatchObject({
      routeTemplate: '/api/files/:fileId/versions/:versionId/content',
      anyOf: ['files:content:read'],
    });
    expect(
      resolveApiTokenRouteRequirement('GET', '/api/files/f1/versions/v1/content-url')
    ).toMatchObject({
      routeTemplate: '/api/files/:fileId/versions/:versionId/content-url',
      anyOf: ['files:content:read'],
    });

    expect(
      normalizeHttpRoute('GET', '/api/upload-operations/11111111-2222-4333-8444-555555555555')
    ).toBe('/api/upload-operations/:operationId');
    expect(
      normalizeHttpRoute('GET', '/v1/oltp/upload-operations/11111111-2222-4333-8444-555555555555')
    ).toBe('/v1/oltp/upload-operations/:operationId');
    expect(normalizeHttpRoute('GET', '/api/files/file-1/versions/ver-1/content-url')).toBe(
      '/api/files/:fileId/versions/:versionId/content-url'
    );
    expect(normalizeHttpRoute('GET', '/api/files/file-1/versions/ver-1/content')).toBe(
      '/api/files/:fileId/versions/:versionId/content'
    );

    const sanitized = sanitizeTelemetryAttributes({
      'http.route': '/api/files/f1/versions/v1/content',
      signedUrl: 'https://storage.example/blob?X-Amz-Signature=deadbeef',
      objectKey: 'tenant/blob/secret',
      detail: 'url=https://s3.example/x?X-Amz-Signature=abcdef123456&foo=bar',
      safe: 'ok',
    });
    expect(sanitized.signedUrl).toBeUndefined();
    expect(sanitized.objectKey).toBeUndefined();
    expect(String(sanitized.detail ?? '')).not.toContain('abcdef123456');
    expect(sanitized.safe).toBe('ok');

    const now = new Date('2026-12-24T00:00:00.000Z');
    const baseEvent = (eventType: string, status: 'allowed' | 'denied') => ({
      id: 'ev-1',
      tenant_id: 't1',
      operation_id: 'op-1',
      event_type: eventType,
      sink: 'retraced',
      payload_json: {
        status,
        actorId: 'u1',
        targetType: 'upload_operation',
        targetId: 'op-1',
      },
      status: 'pending' as const,
      attempts: 0,
      max_attempts: 3,
      lease_token: null,
      lease_expires_at: null,
      available_at: now,
      last_error: null,
      scope_snapshot_json: {
        tenantId: 't1',
        actorId: 'u1',
        targetType: 'upload_operation',
        targetId: 'op-1',
        capturedAt: now.toISOString(),
      },
      delivered_ref: null,
      created_at: now,
      delivered_at: null,
    });

    const completedPayload = buildRetracedEventPayload(
      baseEvent('upload_operation.completed', 'allowed')
    );
    expect(completedPayload.ok).toBe(true);
    if (completedPayload.ok) {
      expect(completedPayload.payload.crud).toBe('u');
    }

    const failedPayload = buildRetracedEventPayload(
      baseEvent('upload_operation.failed', 'denied')
    );
    expect(failedPayload.ok).toBe(true);
    if (failedPayload.ok) {
      expect(failedPayload.payload.crud).toBe('u');
    }
  });

  it('Issue #51 Batch B-1: rejects non-owner and oversized projections in projectUploadOperationDto', () => {
    const now = new Date('2026-12-27T00:00:00.000Z');
    const row = {
      id: 'op-row-guard',
      tenant_id: 'tenant-op-guard',
      operation_id: '11111111-2222-4333-8444-555555555555',
      actor_id: 'owner-1',
      api_token_id: null,
      folder_id: 'folder-1',
      target_file_id: null,
      file_name: 'report.pdf',
      mime_type: 'application/pdf',
      size_bytes: '42',
      conflict_policy: 'fail' as const,
      expected_base_version_id: null,
      expected_sha256: 'a'.repeat(64),
      requested_classification: null,
      request_fingerprint: 'b'.repeat(64),
      session_id: 'sess-1',
      status: 'completed' as const,
      retryable: false,
      failure_code: null,
      failure_message: null,
      file_id: 'file-1',
      version_id: 'ver-1',
      version_num: '1',
      sha256: 'a'.repeat(64),
      committed_size_bytes: '42',
      classification: 'internal' as const,
      completed_at: now,
      expires_at: now,
      retention_until: now,
      created_at: now,
      updated_at: now,
    };
    const otherUser = {
      id: 'member-2',
      tenantId: 'tenant-op-guard',
      email: 'm2@example.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };
    const ownerUser = {
      id: 'owner-1',
      tenantId: 'tenant-op-guard',
      email: 'o1@example.test',
      role: 'member' as const,
      userType: 'member' as const,
      status: 'active' as const,
    };

    // upload-operation-repository.ts:164 — non-owner denied by AccessKit authorize()
    expect(() => projectUploadOperationDto(otherUser, '1:1', row)).toThrowError(
      /AccessKit denied upload_operation read/
    );

    // upload-operation-repository.ts:206 — oversized payload rejected by protectRead()
    expect(() =>
      projectUploadOperationDto(ownerUser, '1:1', {
        ...row,
        file_name: 'x'.repeat(200_000),
      })
    ).toThrowError('LIMIT_EXCEEDED');
  });
});
