import { describe, expect, it } from 'vitest';
import type { OutboxEventRow } from '../../src/db/types.js';
import {
  buildCasBlobObjectKey,
  computeDeduplicationStats,
  normalizeCasSha256,
  parseCasBlobObjectKey,
  validateCasTenantId,
} from '../../src/domain/cas.js';
import { buildRetracedEventPayload } from '../../src/observability/retraced-publisher.js';
import {
  normalizeHttpRoute,
  sanitizeMetricLabels,
} from '../../src/observability/telemetry-sanitizer.js';

const VALID_SHA = 'a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef';
const VALID_BLOB_ID = '550e8400-e29b-41d4-a716-446655440000';

describe('Tenant-Scoped CAS domain helpers', () => {
  it('builds and parses tenant-scoped sharded CAS object keys', () => {
    const key = buildCasBlobObjectKey('tenant-acme', VALID_SHA.toUpperCase(), VALID_BLOB_ID);
    expect(key).toBe(
      `tenants/tenant-acme/blobs/a1/b2/${VALID_SHA}/${VALID_BLOB_ID}`
    );

    expect(parseCasBlobObjectKey(key)).toEqual({
      tenantId: 'tenant-acme',
      sha256: VALID_SHA,
      blobId: VALID_BLOB_ID,
    });

    // Shard mismatch is rejected
    expect(
      parseCasBlobObjectKey(
        `tenants/tenant-acme/blobs/ff/b2/${VALID_SHA}/${VALID_BLOB_ID}`
      )
    ).toBeNull();
    // Non-CAS path is rejected
    expect(parseCasBlobObjectKey(`tenant-acme/file-1/v1/${VALID_SHA}.bin`)).toBeNull();
    // Reserved tenant name is rejected
    expect(
      parseCasBlobObjectKey(`tenants/tenants/blobs/a1/b2/${VALID_SHA}/${VALID_BLOB_ID}`)
    ).toBeNull();
  });

  it('rejects invalid tenantId, sha256, blobId, and >1024 UTF-8 byte keys fail-closed', () => {
    for (const badTenant of ['', '.', '..', 'tenants', 'Tenants', '_chunks', '_CHUNKS', 'a/b', 'a\\b', 't 1', 't\x00']) {
      expect(() => validateCasTenantId(badTenant)).toThrow();
      expect(() => buildCasBlobObjectKey(badTenant, VALID_SHA, VALID_BLOB_ID)).toThrow();
    }

    // L-1: multi-byte UTF-8 tenantId under 1024 chars but over 1024 UTF-8 bytes must fail
    const multiByteTenant = 'あ'.repeat(350); // 350 chars, 1050 UTF-8 bytes
    expect(multiByteTenant.length).toBeLessThan(1024);
    expect(() => buildCasBlobObjectKey(multiByteTenant, VALID_SHA, VALID_BLOB_ID)).toThrow(
      /1024 UTF-8 bytes/
    );

    for (const badSha of ['', 'abc', VALID_SHA.slice(0, 63), `${VALID_SHA}a`, 'g'.repeat(64)]) {
      expect(() => normalizeCasSha256(badSha)).toThrow();
      expect(() => buildCasBlobObjectKey('tenant-1', badSha, VALID_BLOB_ID)).toThrow();
    }

    for (const badBlob of ['', 'short', '../escape', 'bad/blob', 'has space']) {
      expect(() => buildCasBlobObjectKey('tenant-1', VALID_SHA, badBlob)).toThrow();
    }
  });

  it('computes deduplication stats accurately without negative savings or NaN', () => {
    expect(computeDeduplicationStats({ logicalBytes: 0, physicalBlobBytes: 0 })).toEqual({
      savedBytes: 0,
      dedupRatio: 0,
    });
    expect(computeDeduplicationStats({ logicalBytes: 1000, physicalBlobBytes: 250 })).toEqual({
      savedBytes: 750,
      dedupRatio: 0.75,
    });
    expect(computeDeduplicationStats({ logicalBytes: 500, physicalBlobBytes: 800 })).toEqual({
      savedBytes: 0,
      dedupRatio: 0,
    });
  });

  it('normalizes and allowlists all Issue 2.5 HTTP routes for telemetry metrics', () => {
    const cases: Array<[string, string, string]> = [
      ['DELETE', '/v1/oltp/files/file-123/purge', '/v1/oltp/files/:fileId/purge'],
      ['GET', '/v1/oltp/storage/stats', '/v1/oltp/storage/stats'],
      ['POST', '/v1/oltp/storage/stats/reconcile', '/v1/oltp/storage/stats/reconcile'],
      ['GET', '/v1/oltp/storage/duplicates', '/v1/oltp/storage/duplicates'],
      ['POST', '/v1/oltp/storage/gc/run', '/v1/oltp/storage/gc/run'],
      ['GET', '/v1/oltp/governance/legal-holds', '/v1/oltp/governance/legal-holds'],
      [
        'POST',
        '/v1/oltp/governance/legal-holds/hold-9/release',
        '/v1/oltp/governance/legal-holds/:holdId/release',
      ],
      [
        'GET',
        '/v1/oltp/governance/retention-policies',
        '/v1/oltp/governance/retention-policies',
      ],
      [
        'PATCH',
        '/v1/oltp/governance/retention-policies/pol-9',
        '/v1/oltp/governance/retention-policies/:policyId',
      ],
    ];
    for (const [method, rawPath, expected] of cases) {
      const normalized = normalizeHttpRoute(method, rawPath);
      expect(normalized).toBe(expected);
      expect(sanitizeMetricLabels({ 'http.route': normalized })).toEqual({
        'http.route': expected,
      });
    }
  });

  it('C-1: maps all Issue 2.5 Retraced outbox event types without invalid_event rejection', () => {
    const eventTypes = [
      'legal_hold.created',
      'legal_hold.released',
      'retention_policy.created',
      'retention_policy.updated',
      'retention_policy.deleted',
      'trash.purge_blocked',
      'file.purged',
      'storage.blob.gc_scheduled',
      'storage.stats_reconciled',
    ];
    for (const eventType of eventTypes) {
      const row: OutboxEventRow = {
        id: 'evt-1',
        tenant_id: 'tenant-1',
        operation_id: 'op-1',
        event_type: eventType,
        sink: 'retraced',
        payload_json: { status: 'allowed', actorId: 'user-1' },
        status: 'pending',
        attempts: 0,
        max_attempts: 5,
        lease_token: null,
        lease_expires_at: null,
        available_at: new Date(),
        last_error: null,
        scope_snapshot_json: {
          tenantId: 'tenant-1',
          targetType: 'file',
          targetId: 'f-1',
          actorId: 'user-1',
          capturedAt: new Date().toISOString(),
        },
        delivered_ref: null,
        created_at: new Date(),
        delivered_at: null,
      };
      const built = buildRetracedEventPayload(row);
      expect(built.ok, `${eventType} must map cleanly in RetracedPublisher`).toBe(true);
    }
  });
});
