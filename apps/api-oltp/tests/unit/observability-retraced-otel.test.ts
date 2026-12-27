import type { Kysely } from 'kysely';
import { describe, expect, it } from 'vitest';
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  PeriodicExportingMetricReader,
} from '@opentelemetry/sdk-metrics';
import {
  InMemorySpanExporter,
  SimpleSpanProcessor,
  type SpanExporter,
} from '@opentelemetry/sdk-trace';
import type { OltpDatabase, OutboxEventRow } from '../../src/db/types.js';
import { assertNonPrivilegedDbRole } from '../../src/server.js';
import { createOltpTelemetry } from '../../src/observability/otel.js';
import {
  buildRetracedEventPayload,
  createRetracedPublisher,
  deduplicateRetracedEvents,
  resolveRetracedCrud,
  retracedTargetIdOf,
} from '../../src/observability/retraced-publisher.js';
import {
  normalizeHttpRoute,
  sanitizeMetricLabels,
  sanitizeStructuredLogEntry,
  sanitizeTelemetryAttributes,
} from '../../src/observability/telemetry-sanitizer.js';

function makeOutboxRow(overrides: Partial<OutboxEventRow> = {}): OutboxEventRow {
  return {
    id: 'evt-1',
    tenant_id: 'tenant-alpha',
    operation_id: 'op-1',
    event_type: 'folder.created',
    sink: 'retraced',
    payload_json: {
      folderId: 'fld-1',
      actorId: 'u-admin',
      actorEmail: 'admin@example.com',
      changedFields: ['name'],
      secretToken: 'super-secret-value',
    },
    scope_snapshot_json: {
      tenantId: 'tenant-alpha',
      targetType: 'folder',
      targetId: 'fld-1',
      classification: 'confidential',
      capturedAt: '2026-12-17T00:00:00.000Z',
    },
    status: 'processing',
    attempts: 1,
    max_attempts: 5,
    lease_token: 'lease-1',
    lease_expires_at: new Date('2026-12-17T00:05:00.000Z'),
    available_at: new Date('2026-12-17T00:00:00.000Z'),
    last_error: null,
    delivered_ref: null,
    created_at: new Date('2026-12-17T00:00:00.000Z'),
    delivered_at: null,
    ...overrides,
  };
}

describe('Telemetry sanitization & metric cardinality guards (OBS-03 / AC-28)', () => {
  it('strips sensitive keys and redacts SQL, JWT, email, and card/MyNumber values', () => {
    const scrubbed = sanitizeTelemetryAttributes({
      authorization: 'Bearer secret-jwt',
      cookie: 'session=abc',
      token: 'tok_live_123',
      siem_hmac_key_encrypted: 'encrypted-hmac',
      email: 'alice@example.com',
      'db.statement': 'SELECT * FROM users',
      sql: 'DELETE FROM files',
      pattern: 'secret-regex-pattern',
      safeRoute: '/v1/oltp/folders',
      safeStatus: 200,
      noteJwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTEifQ.sig123456',
      noteContact: 'contact bob@corp.example for details',
      noteStatement: 'SELECT id, email FROM users WHERE id = 1',
      noteDigits: 'card 4111-1111-1111-1111 detected',
      safeBoolean: true,
    });

    expect(scrubbed).not.toHaveProperty('authorization');
    expect(scrubbed).not.toHaveProperty('cookie');
    expect(scrubbed).not.toHaveProperty('token');
    expect(scrubbed).not.toHaveProperty('siem_hmac_key_encrypted');
    expect(scrubbed).not.toHaveProperty('email');
    expect(scrubbed).not.toHaveProperty('db.statement');
    expect(scrubbed).not.toHaveProperty('sql');
    expect(scrubbed).not.toHaveProperty('pattern');

    expect(scrubbed.safeRoute).toBe('/v1/oltp/folders');
    expect(scrubbed.safeStatus).toBe(200);
    expect(scrubbed.safeBoolean).toBe(true);
    expect(scrubbed.noteJwt).toBe('[REDACTED]');
    expect(scrubbed.noteContact).toBe('[REDACTED]');
    expect(scrubbed.noteStatement).toBe('[REDACTED]');
    expect(scrubbed.noteDigits).toBe('[REDACTED]');
  });

  it('normalizes HTTP routes to templates and enforces strict low-cardinality metric labels', () => {
    expect(normalizeHttpRoute('GET', '/v1/oltp/files/search?q=secret')).toBe(
      '/v1/oltp/files/search'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/timeline?itemType=folder&itemId=123')).toBe(
      '/v1/oltp/timeline'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/folders/550e8400-e29b-41d4/move')).toBe(
      '/v1/oltp/folders/:folderId/move'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/audit/events')).toBe('/v1/oltp/audit/events');
    expect(normalizeHttpRoute('GET', '/v1/oltp/unknown/999')).toBe('other');
    expect(normalizeHttpRoute('GET', '/api/items/file/file-123/timeline?limit=20')).toBe(
      '/api/items/:itemType/:itemId/timeline'
    );
    expect(normalizeHttpRoute('POST', '/api/items/folder/fld-123/timeline/comments')).toBe(
      '/api/items/:itemType/:itemId/timeline/comments'
    );
    expect(
      normalizeHttpRoute('GET', '/api/items/file/file-123/timeline/submissions/sub-999')
    ).toBe('/api/items/:itemType/:itemId/timeline/submissions/:submissionId');
    expect(normalizeHttpRoute('PATCH', '/api/comments/cmt-42')).toBe('/api/comments/:commentId');
    expect(normalizeHttpRoute('POST', '/api/permissions')).toBe('/api/permissions');
    expect(normalizeHttpRoute('DELETE', '/api/permissions/perm-42')).toBe(
      '/api/permissions/:permissionId'
    );
    expect(normalizeHttpRoute('GET', '/api/principals/search?q=alice&kind=member')).toBe(
      '/api/principals/search'
    );
    expect(normalizeHttpRoute('POST', '/api/notes')).toBe('/api/notes');
    expect(normalizeHttpRoute('GET', '/api/notes/note-1')).toBe('/api/notes/:fileId');
    expect(normalizeHttpRoute('GET', '/api/notes/note-1/versions')).toBe(
      '/api/notes/:fileId/versions'
    );
    expect(normalizeHttpRoute('POST', '/api/notes/note-1/versions/2/restore')).toBe(
      '/api/notes/:fileId/versions/:versionNum/restore'
    );
    expect(normalizeHttpRoute('POST', '/api/notes/note-1/attachments')).toBe(
      '/api/notes/:fileId/attachments'
    );
    expect(normalizeHttpRoute('GET', '/api/notes/note-1/attachments/att-9')).toBe(
      '/api/notes/:fileId/attachments/:attachmentId'
    );
    expect(normalizeHttpRoute('GET', '/api/governance/rules?limit=50')).toBe(
      '/api/governance/rules'
    );
    expect(normalizeHttpRoute('POST', '/api/governance/rules')).toBe('/api/governance/rules');
    expect(normalizeHttpRoute('GET', '/api/governance/workflows?limit=25')).toBe(
      '/api/governance/workflows'
    );
    expect(normalizeHttpRoute('POST', '/api/governance/workflows')).toBe(
      '/api/governance/workflows'
    );
    expect(normalizeHttpRoute('POST', '/api/governance/events')).toBe('/api/governance/events');
    expect(normalizeHttpRoute('GET', '/api/governance/operations/op-123')).toBe(
      '/api/governance/operations/:operationId'
    );
    expect(normalizeHttpRoute('POST', '/api/governance/operations/op-123/cancel')).toBe(
      '/api/governance/operations/:operationId/cancel'
    );
    expect(normalizeHttpRoute('GET', '/api/governance/approvals?status=pending')).toBe(
      '/api/governance/approvals'
    );
    expect(normalizeHttpRoute('POST', '/api/governance/approvals/req-456/decide')).toBe(
      '/api/governance/approvals/:requestId/decide'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/files/file-123/ai-classify')).toBe(
      '/v1/oltp/files/:fileId/ai-classify'
    );
    expect(normalizeHttpRoute('PATCH', '/v1/oltp/files/file-123/classification')).toBe(
      '/v1/oltp/files/:fileId/classification'
    );
    expect(normalizeHttpRoute('POST', '/v1/oltp/ai/suggestions/sug-123/decide')).toBe(
      '/v1/oltp/ai/suggestions/:suggestionId/decide'
    );

    const labels = sanitizeMetricLabels({
      'http.route': '/v1/oltp/audit/events',
      'http.method': 'get',
      'http.status_class': '2xx',
      'outbox.sink': 'retraced',
      'outbox.outcome': 'delivered',
      'outbox.reason': 'rate_limited',
      tenant_id: 'tenant-secret',
      user_id: 'user-123',
      file_id: 'file-456',
      operation_id: 'op-789',
      request_id: 'req-abc',
      correlation_id: 'corr-xyz',
    });

    expect(labels).toEqual({
      'http.route': '/v1/oltp/audit/events',
      'http.method': 'GET',
      'http.status_class': '2xx',
      'outbox.sink': 'retraced',
      'outbox.outcome': 'delivered',
      'outbox.reason': 'rate_limited',
    });

    const coerced = sanitizeMetricLabels({
      'http.route': '/v1/oltp/folders/12345-raw-uuid',
      'http.method': 'WEIRD',
      'http.status_class': '9xx',
      'outbox.sink': 'custom_sink',
      'outbox.reason': 'Bearer tokensecret1234',
    });
    expect(coerced).toEqual({
      'http.route': 'other',
      'http.method': 'other',
      'http.status_class': 'other',
      'outbox.sink': 'other',
      'outbox.reason': 'other',
    });
  });

  it('keeps correlation/trace IDs on structured logs while scrubbing secret fields', () => {
    const entry = sanitizeStructuredLogEntry({
      level: 'info',
      event: 'http.request',
      correlationId: 'req-corr-01',
      traceId: '0123456789abcdef0123456789abcdef',
      spanId: '0123456789abcdef',
      operationId: 'op-123',
      fields: {
        authorization: 'Bearer secret',
        'http.route': '/v1/oltp/folders',
      },
    });
    expect(entry.correlationId).toBe('req-corr-01');
    expect(entry.traceId).toBe('0123456789abcdef0123456789abcdef');
    expect(entry.operationId).toBe('op-123');
    expect(entry).not.toHaveProperty('authorization');
    expect(entry['http.route']).toBe('/v1/oltp/folders');
  });
});

describe('Retraced event builder & publisher HTTP contract (OBS-02 / AC-27 / AC-29)', () => {
  it('qualifies target IDs with tenant + type and enforces immutable scope snapshot consistency', () => {
    expect(
      retracedTargetIdOf({
        tenantId: 'org/a%1',
        targetType: 'folder',
        targetId: 'fld/100',
      })
    ).toBe('org%2Fa%251/folder/fld%2F100');

    expect(resolveRetracedCrud('folder.created')).toBe('c');
    expect(resolveRetracedCrud('permission.granted')).toBe('c');
    expect(resolveRetracedCrud('file.renamed')).toBe('u');
    expect(resolveRetracedCrud('audit.viewer_token.issue')).toBe('c');
    expect(resolveRetracedCrud('governance.dlp_rule.update')).toBe('u');
    expect(resolveRetracedCrud('comment.deleted')).toBe('d');
    expect(resolveRetracedCrud('unknown.action')).toBeUndefined();

    const built = buildRetracedEventPayload(makeOutboxRow());
    expect(built.ok).toBe(true);
    if (built.ok) {
      expect(built.payload.external_id).toBe('evt-1');
      expect(built.payload.fields.eventId).toBe('evt-1');
      expect(built.payload.fields.operationId).toBe('op-1');
      expect(built.payload.group.id).toBe('tenant-alpha');
      expect(built.payload.actor).toEqual({ id: 'u-admin', name: 'u-admin' });
      expect(built.payload.target).toEqual({
        id: 'tenant-alpha/folder/fld-1',
        type: 'folder',
      });
      const serialized = JSON.stringify(built.payload);
      expect(serialized).not.toContain('admin@example.com');
      expect(serialized).not.toContain('super-secret-value');
    }

    const tampered = buildRetracedEventPayload(
      makeOutboxRow({
        tenant_id: 'tenant-alpha',
        scope_snapshot_json: {
          tenantId: 'tenant-evil',
          targetType: 'folder',
          targetId: 'fld-1',
        },
      })
    );
    expect(tampered).toEqual({ ok: false, reason: 'stored_invalid_scope' });

    const actorFromScope = buildRetracedEventPayload(
      makeOutboxRow({
        event_type: 'folder.moved',
        payload_json: { folderId: 'fld-1' },
        scope_snapshot_json: {
          tenantId: 'tenant-alpha',
          targetType: 'folder',
          targetId: 'fld-1',
          actorId: 'u-mover',
          capturedAt: '2026-12-17T00:00:00.000Z',
        },
      })
    );
    expect(actorFromScope.ok).toBe(true);
    if (actorFromScope.ok) {
      expect(actorFromScope.payload.actor).toEqual({ id: 'u-mover', name: 'u-mover' });
    }
  });

  it('classifies HTTP 201, >64KiB receipt, 409 duplicate, 429 Retry-After, 5xx, 4xx, redirect, timeout, and concurrency cap', async () => {
    const tokenSecret = 'pub_token_super_secret';
    let currentInFlight = 0;
    let maxObservedInFlight = 0;

    const mockFetch: typeof globalThis.fetch = async (url, init) => {
      expect(init?.redirect).toBe('error');
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe(`token=${tokenSecret}`);
      if (String(url).includes('/event')) {
        expect(headers['Idempotency-Key']).toBe('evt-1');
      }

      const urlStr = String(url);
      if (urlStr.includes('/event')) {
        const body = JSON.parse(String(init?.body)) as { fields: { status?: string } };
        const mode = body.fields.status;
        if (mode === 'created') {
          return new Response(JSON.stringify({ id: 'rcpt-123', hash: 'sha-abc' }), {
            status: 201,
          });
        }
        if (mode === 'huge') {
          return new Response('x'.repeat(70 * 1024), { status: 201 });
        }
        if (mode === 'duplicate') {
          return new Response('already exists', { status: 409 });
        }
        if (mode === 'rate') {
          return new Response('slow down', {
            status: 429,
            headers: { 'Retry-After': '5' },
          });
        }
        if (mode === 'unavail') {
          return new Response('bad gateway', { status: 503 });
        }
        if (mode === 'unauth') {
          return new Response('bad token', { status: 401 });
        }
        if (mode === 'missing') {
          return new Response('not found', { status: 404 });
        }
        if (mode === 'large') {
          return new Response('too big', { status: 413 });
        }
        if (mode === 'invalid') {
          return new Response('bad payload', { status: 422 });
        }
        if (mode === 'slow') {
          return new Promise<Response>((_, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const e = new Error('Timed out');
              e.name = 'TimeoutError';
              reject(e);
            });
          });
        }
        if (mode === 'concurrent') {
          currentInFlight += 1;
          maxObservedInFlight = Math.max(maxObservedInFlight, currentInFlight);
          await new Promise((r) => setTimeout(r, 30));
          currentInFlight -= 1;
          return new Response(JSON.stringify({ id: 'rcpt-c', hash: 'h-c' }), { status: 201 });
        }
      }
      throw new Error('unexpected url');
    };

    const pub = createRetracedPublisher({
      baseUrl: 'http://127.0.0.1:9999',
      projectId: 'proj-files',
      token: tokenSecret,
      fetch: mockFetch,
      timeoutMs: 120,
      maxConcurrent: 2,
    });

    const rowWithStatus = (status: string) =>
      makeOutboxRow({
        payload_json: { folderId: 'fld-1', actorId: 'u-admin', status },
      });

    expect(await pub.publishEvent(rowWithStatus('created'))).toEqual({
      status: 'delivered',
      receiptId: 'rcpt-123',
      receiptHash: 'sha-abc',
    });
    expect(await pub.publishEvent(rowWithStatus('huge'))).toEqual({
      status: 'delivered',
    });
    expect(await pub.publishEvent(rowWithStatus('duplicate'))).toEqual({
      status: 'delivered',
      duplicate: true,
    });
    expect(await pub.publishEvent(rowWithStatus('rate'))).toEqual({
      status: 'retry',
      reason: 'rate_limited',
      retryAfterMs: 5000,
    });
    expect(await pub.publishEvent(rowWithStatus('unavail'))).toEqual({
      status: 'retry',
      reason: 'unavailable',
    });
    expect(await pub.publishEvent(rowWithStatus('unauth'))).toEqual({
      status: 'retry',
      reason: 'unauthorized',
    });
    expect(await pub.publishEvent(rowWithStatus('missing'))).toEqual({
      status: 'retry',
      reason: 'not_found',
    });
    expect(await pub.publishEvent(rowWithStatus('large'))).toEqual({
      status: 'rejected',
      reason: 'too_large',
    });
    expect(await pub.publishEvent(rowWithStatus('invalid'))).toEqual({
      status: 'rejected',
      reason: 'invalid_event',
    });

    const timeoutRes = await pub.publishEvent(rowWithStatus('slow'));
    expect(timeoutRes).toEqual({ status: 'retry', reason: 'timeout' });
    expect(JSON.stringify(timeoutRes)).not.toContain(tokenSecret);

    // Concurrency limiter bounds in-flight calls to maxConcurrent=2.
    await Promise.all([
      pub.publishEvent(rowWithStatus('concurrent')),
      pub.publishEvent(rowWithStatus('concurrent')),
      pub.publishEvent(rowWithStatus('concurrent')),
      pub.publishEvent(rowWithStatus('concurrent')),
    ]);
    expect(maxObservedInFlight).toBeLessThanOrEqual(2);

    // Reader-side deterministic deduplication for append-only Retraced retries.
    const deduped = deduplicateRetracedEvents([
      {
        id: 'retraced-b',
        external_id: 'evt-dup',
        received: '2026-12-17T00:00:02.000Z',
        fields: { eventId: 'evt-dup' },
      },
      {
        id: 'retraced-a',
        external_id: 'evt-dup',
        received: '2026-12-17T00:00:01.000Z',
        fields: { eventId: 'evt-dup' },
      },
      {
        id: 'retraced-c',
        external_id: 'evt-other',
        received: '2026-12-17T00:00:03.000Z',
        fields: { eventId: 'evt-other' },
      },
    ]);
    expect(deduped.map((e) => e.id)).toEqual(['retraced-a', 'retraced-c']);

    // Valid UUIDs whose final 12 characters are all numeric must NOT collapse to '[REDACTED]'.
    const uuidNum1 = '00000000-0000-4000-8000-123456789012';
    const uuidNum2 = '00000000-0000-4000-8000-987654321098';
    const p1 = buildRetracedEventPayload(makeOutboxRow({ id: uuidNum1, operation_id: uuidNum1 }));
    const p2 = buildRetracedEventPayload(makeOutboxRow({ id: uuidNum2, operation_id: uuidNum2 }));
    expect(p1.ok && p2.ok).toBe(true);
    if (p1.ok && p2.ok) {
      expect(p1.payload.fields.eventId).toBe(uuidNum1);
      expect(p2.payload.fields.eventId).toBe(uuidNum2);
      const dedupedNumericUuids = deduplicateRetracedEvents([
        { id: 'r1', external_id: p1.payload.external_id, fields: p1.payload.fields },
        { id: 'r2', external_id: p2.payload.external_id, fields: p2.payload.fields },
      ]);
      expect(dedupedNumericUuids.map((e) => e.id)).toEqual(['r1', 'r2']);
    }

    // Even if a legacy event has fields.eventId === '[REDACTED]', external_id still keeps events distinct.
    const legacyRedacted = deduplicateRetracedEvents([
      { id: 'r-old-1', external_id: uuidNum1, fields: { eventId: '[REDACTED]' } },
      { id: 'r-old-2', external_id: uuidNum2, fields: { eventId: '[REDACTED]' } },
    ]);
    expect(legacyRedacted.map((e) => e.id)).toEqual(['r-old-1', 'r-old-2']);
  });
});

describe('OpenTelemetry SDK wrapper resilience & sampling (OBS-03 / AC-28 / AC-29)', () => {
  it('exports sanitized spans & low-cardinality metrics in-memory and drops spans when sampleRatio=0', async () => {
    const spanExporter = new InMemorySpanExporter();
    const metricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const metricReader = new PeriodicExportingMetricReader({
      exporter: metricExporter,
      exportIntervalMillis: 60_000,
    });
    const logs: string[] = [];

    const telemetry = createOltpTelemetry({
      spanProcessors: [new SimpleSpanProcessor({ exporter: spanExporter })],
      metricReaders: [metricReader],
      traceSampleRatio: 1,
      logSink: (line) => logs.push(line),
    });

    const { span } = telemetry.startSpan('test.op', {
      'http.route': '/v1/oltp/folders',
      authorization: 'Bearer secret-token',
      rawEmail: 'user@example.com',
      contactDetail: 'user@example.com',
      'correlation.id': 'corr-1',
    });
    span.end();

    telemetry.recordHttpRequest({
      method: 'POST',
      routeTemplate: '/v1/oltp/folders',
      statusCode: 201,
      durationMs: 12,
    });
    telemetry.recordOutboxDelivery({
      sink: 'retraced',
      outcome: 'delivered',
      durationMs: 4,
    });
    telemetry.recordOutboxBacklog({
      sink: 'retraced',
      tenantId: 'tenant-alpha',
      pending: 5,
      processing: 0,
      deadLetter: 1,
      oldestPendingAgeMs: 1200,
    });
    // Second healthy tenant reporting 0 must NOT wipe tenant-alpha's pending/dead-letter gauges.
    telemetry.recordOutboxBacklog({
      sink: 'retraced',
      tenantId: 'tenant-beta',
      pending: 0,
      processing: 0,
      deadLetter: 0,
      oldestPendingAgeMs: 0,
    });

    await telemetry.forceFlush();

    const spans = spanExporter.getFinishedSpans();
    expect(spans).toHaveLength(1);
    expect(spans[0]!.attributes['http.route']).toBe('/v1/oltp/folders');
    expect(spans[0]!.attributes['correlation.id']).toBe('corr-1');
    expect(spans[0]!.attributes).not.toHaveProperty('authorization');
    expect(spans[0]!.attributes).not.toHaveProperty('rawEmail');
    expect(spans[0]!.attributes.contactDetail).toBe('[REDACTED]');

    const collected = metricExporter.getMetrics();
    const metricJson = JSON.stringify(collected);
    expect(metricJson).toContain('oltp.http.requests');
    expect(metricJson).toContain('oltp.outbox.deliveries');
    expect(metricJson).toContain('oltp.outbox.pending');
    expect(metricJson).not.toContain('tenant_id');
    expect(metricJson).not.toContain('tenant-alpha');
    expect(metricJson).not.toContain('tenant-beta');
    expect(metricJson).not.toContain('correlation.id');

    const scopeMetrics = collected.flatMap((rm) => rm.scopeMetrics).flatMap((sm) => sm.metrics);
    const pendingMetric = scopeMetrics.find((m) => m.descriptor.name === 'oltp.outbox.pending');
    const ageMetric = scopeMetrics.find(
      (m) => m.descriptor.name === 'oltp.outbox.oldest_pending_age_ms'
    );
    expect(pendingMetric?.dataPoints[0]?.value).toBe(5);
    expect(ageMetric?.dataPoints[0]?.value).toBe(1200);

    await telemetry.shutdown();

    // Sampling=0 drops trace spans cleanly without throwing.
    const unsampledExporter = new InMemorySpanExporter();
    const unsampled = createOltpTelemetry({
      spanProcessors: [new SimpleSpanProcessor({ exporter: unsampledExporter })],
      traceSampleRatio: 0,
    });
    const handle = unsampled.startSpan('unsampled.op', { 'http.route': '/health' });
    handle.span.end();
    await unsampled.forceFlush();
    expect(unsampledExporter.getFinishedSpans()).toHaveLength(0);
    await unsampled.shutdown();
  });

  it('isolates throwing or hanging telemetry exporters without blocking shutdown', async () => {
    const brokenExporter: SpanExporter = {
      export() {
        throw new Error('collector crashed');
      },
      shutdown() {
        return new Promise<void>(() => {
          // Intentionally never resolves to prove shutdown timeout isolation.
        });
      },
      forceFlush() {
        return Promise.reject(new Error('flush failed'));
      },
    };

    const telemetry = createOltpTelemetry({
      spanProcessors: [new SimpleSpanProcessor({ exporter: brokenExporter })],
      exportTimeoutMs: 120,
    });

    const { span } = telemetry.startSpan('op.under.broken.exporter');
    expect(() => span.end()).not.toThrow();

    const start = Date.now();
    await expect(telemetry.forceFlush(120)).resolves.toBeUndefined();
    await expect(telemetry.shutdown(120)).resolves.toBeUndefined();
    expect(Date.now() - start).toBeLessThan(1500);
  });

  it('normalizes /v1/oltp/ops/health and enforces fail-closed DB role privilege check', async () => {
    expect(normalizeHttpRoute('GET', '/v1/oltp/ops/health')).toBe('/v1/oltp/ops/health');

    const mockDb = (row: {
      current_user: string;
      session_user?: string;
      direct_super: boolean;
      direct_bypassrls: boolean;
      direct_createrole?: boolean;
      member_of_super?: boolean;
      member_of_bypassrls?: boolean;
      member_of_createrole?: boolean;
      owns_or_member_of_table_owner?: boolean;
    }) =>
      ({
        getExecutor: () => ({
          transformQuery: <T>(node: T) => node,
          compileQuery: () => ({ sql: '', parameters: [] }),
          executeQuery: async () => ({
            rows: [
              {
                current_user: row.current_user,
                session_user: row.session_user ?? row.current_user,
                direct_super: row.direct_super,
                direct_bypassrls: row.direct_bypassrls,
                direct_createrole: row.direct_createrole ?? false,
                member_of_super: row.member_of_super ?? false,
                member_of_bypassrls: row.member_of_bypassrls ?? false,
                member_of_createrole: row.member_of_createrole ?? false,
                owns_or_member_of_table_owner: row.owns_or_member_of_table_owner ?? false,
              },
            ],
          }),
          withConnectionProvider: () => ({}),
        }),
      }) as unknown as Kysely<OltpDatabase>;

    await expect(
      assertNonPrivilegedDbRole(
        mockDb({ current_user: 'postgres', direct_super: true, direct_bypassrls: true })
      )
    ).rejects.toThrow(/Refusing startup with privileged PostgreSQL role/);

    await expect(
      assertNonPrivilegedDbRole(
        mockDb({ current_user: 'bypass_user', direct_super: false, direct_bypassrls: true })
      )
    ).rejects.toThrow(/Refusing startup with privileged PostgreSQL role/);

    await expect(
      assertNonPrivilegedDbRole(
        mockDb({ current_user: 'files_app_oltp', direct_super: false, direct_bypassrls: false })
      )
    ).resolves.toEqual({
      runtimeRole: 'files_app_oltp',
      sessionRole: 'files_app_oltp',
      isSuperuser: false,
      bypassRls: false,
      isCreateRole: false,
      isMemberOfSuperuser: false,
      isMemberOfBypassRls: false,
      isMemberOfCreateRole: false,
      ownsOrMemberOfTableOwner: false,
    });
  });

  it('maps all Draflow governance outbox event types in resolveRetracedCrud and buildRetracedEventPayload', () => {
    const expected: Array<[string, 'c' | 'r' | 'u' | 'd', boolean]> = [
      ['governance.rule.published', 'c', false],
      ['governance.workflow.published', 'c', false],
      ['governance.approval.requested', 'c', false],
      ['governance.approval.expired', 'u', false],
      ['governance.approval.rejected', 'u', false],
      ['governance.operation.committed', 'u', false],
      ['governance.operation.refused', 'u', true],
      ['governance.operation.canceled', 'd', false],
    ];

    for (const [eventType, crud, expectFailure] of expected) {
      expect(resolveRetracedCrud(eventType), eventType).toBe(crud);
      const row = makeOutboxRow({
        id: `evt-${eventType}`,
        event_type: eventType,
        payload_json: {
          operationId: 'op-gov-1',
          actorId: 'u-secadmin',
          ...(eventType === 'governance.operation.refused' ? { status: 'refused' } : {}),
        },
      });
      const built = buildRetracedEventPayload(row);
      expect(built.ok, eventType).toBe(true);
      if (built.ok) {
        expect(built.payload.crud).toBe(crud);
        expect(built.payload.is_failure).toBe(expectFailure);
      }
    }
  });

  it('maps all Nobita note outbox event types (including note.attachment_uploaded) in resolveRetracedCrud', () => {
    const expected: Array<[string, 'c' | 'u' | 'd']> = [
      ['note.created', 'c'],
      ['note.updated', 'u'],
      ['note.deleted', 'd'],
      ['note.attachment_uploaded', 'c'],
    ];

    for (const [eventType, crud] of expected) {
      expect(resolveRetracedCrud(eventType), eventType).toBe(crud);
      const row = makeOutboxRow({
        id: `evt-${eventType}`,
        event_type: eventType,
        payload_json: {
          fileId: 'file-note-1',
          actorId: 'u-editor',
        },
      });
      const built = buildRetracedEventPayload(row);
      expect(built.ok, eventType).toBe(true);
      if (built.ok) {
        expect(built.payload.crud).toBe(crud);
        expect(built.payload.actor.id).toBe('u-editor');
      }
    }
  });

  it('normalizes all 8 Issue #3 HTTP routes and forwards AI audit metadata fields to Retraced', () => {
    expect(normalizeHttpRoute('GET', '/api/files/f-1/classification-status')).toBe(
      '/api/files/:fileId/classification-status'
    );
    expect(normalizeHttpRoute('GET', '/api/admin/folder-ai-policies')).toBe(
      '/api/admin/folder-ai-policies'
    );
    expect(normalizeHttpRoute('GET', '/api/admin/folder-ai-policies/fld-1')).toBe(
      '/api/admin/folder-ai-policies/:folderId'
    );
    expect(
      normalizeHttpRoute('POST', '/api/admin/folder-ai-policies/fld-1/cancel-queued-jobs')
    ).toBe('/api/admin/folder-ai-policies/:folderId/cancel-queued-jobs');
    expect(normalizeHttpRoute('GET', '/v1/oltp/files/f-1/classification-status')).toBe(
      '/v1/oltp/files/:fileId/classification-status'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/governance/folder-ai-policies')).toBe(
      '/v1/oltp/governance/folder-ai-policies'
    );
    expect(normalizeHttpRoute('GET', '/v1/oltp/governance/folder-ai-policies/fld-1')).toBe(
      '/v1/oltp/governance/folder-ai-policies/:folderId'
    );
    expect(
      normalizeHttpRoute('POST', '/v1/oltp/governance/folder-ai-policies/fld-1/cancel-queued-jobs')
    ).toBe('/v1/oltp/governance/folder-ai-policies/:folderId/cancel-queued-jobs');

    const row = makeOutboxRow({
      id: 'evt-ai-job-1',
      event_type: 'ai.classification_job_completed',
      payload_json: {
        fileId: 'file-1',
        actorId: 'u-admin',
        versionId: 'ver-uuid-1',
        fileVersion: '2',
        policyVersion: '3',
        decisionReason: 'suggestion_pending_review',
        routeId: 'local-ollama',
        destinationZone: 'local_closed',
        outcome: 'completed',
      },
    });
    const built = buildRetracedEventPayload(row);
    expect(built.ok).toBe(true);
    if (built.ok) {
      expect(built.payload.fields.versionId).toBe('ver-uuid-1');
      expect(built.payload.fields.fileVersion).toBe('2');
      expect(built.payload.fields.policyVersion).toBe('3');
      expect(built.payload.fields.decisionReason).toBe('suggestion_pending_review');
      expect(built.payload.fields.routeId).toBe('local-ollama');
      expect(built.payload.fields.destinationZone).toBe('local_closed');
      expect(built.payload.fields.outcome).toBe('completed');
    }
  });

  it('normalizes Issue #4 retention/restore/purge routes and classifies Retraced CRUD events', () => {
    const routes: Array<[string, string, string]> = [
      ['GET', '/api/governance/retention-guarantees', '/api/governance/retention-guarantees'],
      ['POST', '/api/governance/version-retentions/backfill', '/api/governance/version-retentions/backfill'],
      ['POST', '/api/files/f-1/versions/prune', '/api/files/:fileId/versions/prune'],
      ['GET', '/api/files/f-1/versions/v-1/restore-preview', '/api/files/:fileId/versions/:versionId/restore-preview'],
      ['POST', '/api/files/f-1/versions/v-1/restore', '/api/files/:fileId/versions/:versionId/restore'],
      ['POST', '/api/trash/restore-preview', '/api/trash/restore-preview'],
      ['POST', '/api/trash/restore', '/api/trash/restore'],
      ['POST', '/api/trash/bulk-purge', '/api/trash/bulk-purge'],
      ['GET', '/api/trash/purge-jobs/job-1', '/api/trash/purge-jobs/:jobId'],
      ['DELETE', '/api/folders/fld-1/purge', '/api/folders/:folderId/purge'],
      ['GET', '/v1/oltp/governance/retention-guarantees', '/v1/oltp/governance/retention-guarantees'],
      ['POST', '/v1/oltp/governance/version-retentions/backfill', '/v1/oltp/governance/version-retentions/backfill'],
      ['POST', '/v1/oltp/governance/trash-purge/run', '/v1/oltp/governance/trash-purge/run'],
      ['POST', '/v1/oltp/files/f-1/versions/prune', '/v1/oltp/files/:fileId/versions/prune'],
      ['GET', '/v1/oltp/files/f-1/versions/v-1/restore-preview', '/v1/oltp/files/:fileId/versions/:versionId/restore-preview'],
      ['POST', '/v1/oltp/files/f-1/versions/v-1/restore', '/v1/oltp/files/:fileId/versions/:versionId/restore'],
      ['POST', '/v1/oltp/trash/restore-preview', '/v1/oltp/trash/restore-preview'],
      ['POST', '/v1/oltp/trash/restore', '/v1/oltp/trash/restore'],
      ['POST', '/v1/oltp/trash/bulk-purge', '/v1/oltp/trash/bulk-purge'],
      ['GET', '/v1/oltp/trash/purge-jobs/job-1', '/v1/oltp/trash/purge-jobs/:jobId'],
      ['DELETE', '/v1/oltp/folders/fld-1/purge', '/v1/oltp/folders/:folderId/purge'],
    ];
    for (const [method, rawPath, expected] of routes) {
      expect(normalizeHttpRoute(method, rawPath), rawPath).toBe(expected);
    }

    const cases: Array<[string, 'u' | 'd']> = [
      ['file.version_restored', 'u'],
      ['file.version_restore_failed', 'u'],
      ['file.prune_blocked', 'u'],
      ['version_retention.backfilled', 'u'],
      ['trash.restored', 'u'],
      ['file.versions_pruned', 'd'],
      ['folder.purged', 'd'],
    ];
    for (const [eventType, crud] of cases) {
      const built = buildRetracedEventPayload(
        makeOutboxRow({
          id: `evt-${eventType}`,
          event_type: eventType,
          payload_json: {
            fileId: 'f-1',
            actorId: 'u-admin',
            incidentId: 'inc-123',
            code: 'VERSION_HASH_MISMATCH',
            sourceVersionId: 'ver-1',
            previousCurrentVersionId: 'ver-2',
            restoredVersionId: 'ver-3',
            sha256Verified: true,
            prunedCount: 1,
            skippedCount: 2,
          },
        })
      );
      expect(built.ok, eventType).toBe(true);
      if (built.ok) {
        expect(built.payload.crud).toBe(crud);
        expect(built.payload.fields.incidentId).toBe('inc-123');
        expect(built.payload.fields.code).toBe('VERSION_HASH_MISMATCH');
        expect(built.payload.fields.sourceVersionId).toBe('ver-1');
        expect(built.payload.fields.previousCurrentVersionId).toBe('ver-2');
        expect(built.payload.fields.restoredVersionId).toBe('ver-3');
        expect(built.payload.fields.sha256Verified).toBe('true');
        expect(built.payload.fields.prunedCount).toBe('1');
        expect(built.payload.fields.skippedCount).toBe('2');
      }
    }
  });

  it('enforces fail-closed CRUD/payload rejection, 4xx client_error rejection, and mid-flight abort retry (Issue #51 / C-12d)', async () => {
    const unmapped = makeOutboxRow({ id: 'evt-unmapped', event_type: 'unknown.unmapped_event' });
    expect(buildRetracedEventPayload(unmapped)).toEqual({ ok: false, reason: 'invalid_event' });

    let fetchCalls = 0;
    const publisherNoFetch = createRetracedPublisher({
      baseUrl: 'https://retraced.example.test',
      projectId: 'proj-1',
      token: 'tok-test',
      fetch: async () => {
        fetchCalls += 1;
        return new Response(JSON.stringify({ id: 'r1' }), { status: 201 });
      },
    });
    expect(await publisherNoFetch.publishEvent(unmapped)).toEqual({
      status: 'rejected',
      reason: 'invalid_event',
    });
    expect(fetchCalls).toBe(0);

    const publisher418 = createRetracedPublisher({
      baseUrl: 'https://retraced.example.test',
      projectId: 'proj-1',
      token: 'tok-test',
      fetch: async () => new Response('teapot', { status: 418 }),
    });
    expect(await publisher418.publishEvent(makeOutboxRow({ id: 'evt-418' }))).toEqual({
      status: 'rejected',
      reason: 'client_error',
    });

    const ac = new AbortController();
    const publisherAbort = createRetracedPublisher({
      baseUrl: 'https://retraced.example.test',
      projectId: 'proj-1',
      token: 'tok-test',
      fetch: async () => {
        ac.abort();
        throw new TypeError('aborted mid-flight');
      },
    });
    expect(await publisherAbort.publishEvent(makeOutboxRow({ id: 'evt-abort' }), { signal: ac.signal })).toEqual({
      status: 'retry',
      reason: 'aborted',
    });
  });

  it('maps auth.email_unverified_blocked to Retraced CRUD u and builds a valid payload', () => {
    expect(resolveRetracedCrud('auth.email_unverified_blocked')).toBe('u');
    const built = buildRetracedEventPayload(
      makeOutboxRow({
        id: 'evt-unverified-email',
        event_type: 'auth.email_unverified_blocked',
        payload_json: {
          tenantId: 'tenant-1',
          actorId: null,
          provider: 'okta',
          issuer: 'https://idp.example.test',
          status: 'blocked',
        },
      })
    );
    expect(built.ok).toBe(true);
  });
});
