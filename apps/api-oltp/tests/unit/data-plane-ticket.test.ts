import { describe, expect, it } from 'vitest';
import {
  signDeliveryTicket,
  verifyDeliveryTicket,
  type DeliveryTicketPayload,
} from '../../src/domain/data-plane-ticket.js';
import {
  buildRetracedEventPayload,
  resolveRetracedCrud,
} from '../../src/observability/retraced-publisher.js';
import { normalizeHttpRoute } from '../../src/observability/telemetry-sanitizer.js';
import type { OutboxEventRow } from '../../src/db/types.js';

const TEST_SECRET = 'ts-data-plane-ticket-secret-0123456789abcdef0123456789abcdef';

function samplePayload(exp: number): DeliveryTicketPayload {
  return {
    v: 1,
    jti: 'jti-unit-1',
    tenantId: 'tenant-alpha',
    actorId: 'u-viewer',
    actorEmail: 'viewer@alpha.test',
    fileId: 'file-1',
    fileVersion: '2',
    authzEpoch: '3:1',
    intent: 'preview',
    exp,
  };
}

describe('Data plane delivery ticket signing, verification & telemetry routes', () => {
  it('round-trips valid tickets and rejects tampered, expired, or wrong-secret tokens', () => {
    const payload = samplePayload(1_800_000_120);
    const token = signDeliveryTicket(payload, TEST_SECRET);
    expect(token.startsWith('v1.')).toBe(true);

    const ok = verifyDeliveryTicket(token, TEST_SECRET, 1_800_000_060);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.payload).toEqual(payload);
    }

    expect(verifyDeliveryTicket(token, TEST_SECRET, 1_800_000_121)).toEqual({
      ok: false,
      code: 'TICKET_EXPIRED',
    });

    expect(
      verifyDeliveryTicket(token, 'wrong-secret-0123456789abcdef0123456789abcdef', 1_800_000_060)
    ).toEqual({
      ok: false,
      code: 'INVALID_TICKET',
    });

    const parts = token.split('.');
    const forgedPayload = Buffer.from(
      JSON.stringify({ ...payload, actorId: 'u-admin' }),
      'utf8'
    ).toString('base64url');
    expect(
      verifyDeliveryTicket(`${parts[0]}.${forgedPayload}.${parts[2]}`, TEST_SECRET, 1_800_000_060)
    ).toEqual({
      ok: false,
      code: 'INVALID_TICKET',
    });

    expect(() => signDeliveryTicket(payload, 'too-short')).toThrow(/at least 32 bytes/);
  });

  it('normalizes delivery routes and maps delivery audit events in Retraced CRUD mapper', () => {
    expect(normalizeHttpRoute('POST', '/v1/oltp/files/file-abc/delivery-ticket')).toBe(
      '/v1/oltp/files/:fileId/delivery-ticket'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/internal/delivery/reauthorize')).toBe(
      '/v1/oltp/internal/delivery/reauthorize'
    );

    const expected: Array<[string, 'c' | 'r' | 'u']> = [
      ['delivery.ticket.issued', 'c'],
      ['delivery.reauthz.approved', 'u'],
      ['file.download', 'r'],
      ['file.viewed', 'r'],
    ];
    for (const [eventType, crud] of expected) {
      expect(resolveRetracedCrud(eventType), eventType).toBe(crud);
      const row: OutboxEventRow = {
        id: `evt-${eventType}`,
        tenant_id: 'tenant-alpha',
        operation_id: 'op-1',
        event_type: eventType,
        sink: 'retraced',
        payload_json: { actorId: 'u-viewer', fileId: 'file-1', status: 'allowed' },
        scope_snapshot_json: {
          tenantId: 'tenant-alpha',
          targetType: 'file',
          targetId: 'file-1',
          actorId: 'u-viewer',
          capturedAt: '2026-12-19T00:00:00.000Z',
        },
        status: 'pending',
        attempts: 0,
        max_attempts: 5,
        lease_token: null,
        lease_expires_at: null,
        available_at: new Date('2026-12-19T00:00:00.000Z'),
        last_error: null,
        delivered_ref: null,
        created_at: new Date('2026-12-19T00:00:00.000Z'),
        delivered_at: null,
      };
      const built = buildRetracedEventPayload(row);
      expect(built.ok, eventType).toBe(true);
      if (built.ok) {
        expect(built.payload.crud).toBe(crud);
        expect(built.payload.actor.id).toBe('u-viewer');
      }
    }
  });
});
