import {
  ROOT_CONTEXT,
  SpanKind,
  SpanStatusCode,
  TraceFlags,
  trace,
  type Context,
  type Counter,
  type Histogram,
  type Meter,
  type Span,
  type Tracer,
} from '@opentelemetry/api';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import {
  MeterProvider,
  PeriodicExportingMetricReader,
  type MetricReader,
} from '@opentelemetry/sdk-metrics';
import {
  AlwaysOffSampler,
  AlwaysOnSampler,
  BatchSpanProcessor,
  TraceIdRatioBasedSampler,
  TracerProvider,
  type ReadableSpan,
  type Sampler,
  type SpanExporter,
  type SpanProcessor,
} from '@opentelemetry/sdk-trace';
import {
  httpStatusClass,
  sanitizeMetricLabels,
  sanitizeStructuredLogEntry,
  sanitizeTelemetryAttributes,
  sanitizeTelemetryString,
  type StructuredLogInput,
} from './telemetry-sanitizer.js';

export interface OltpTelemetryConfig {
  serviceName?: string;
  serviceVersion?: string;
  otlpEndpoint?: string;
  traceSampleRatio?: number;
  metricExportIntervalMs?: number;
  exportTimeoutMs?: number;
  spanProcessors?: SpanProcessor[];
  metricReaders?: MetricReader[];
  logSink?: (line: string) => void;
}

export interface HttpRequestTelemetryInput {
  method: string;
  routeTemplate: string;
  statusCode: number;
  durationMs: number;
}

export interface OutboxDeliveryTelemetryInput {
  sink: string;
  outcome: string;
  reason?: string;
  durationMs: number;
}

export interface OutboxBacklogTelemetryInput {
  sink: string;
  tenantId?: string;
  pending: number;
  processing: number;
  deadLetter: number;
  oldestPendingAgeMs: number;
}

export interface OltpTelemetry {
  readonly enabled: boolean;
  readonly tracer: Tracer;
  readonly meter: Meter;
  startSpan(
    name: string,
    attributes?: Record<string, unknown>,
    parentContext?: Context,
    kind?: SpanKind
  ): { span: Span; context: Context };
  recordExceptionSafe(span: Span, err: unknown): void;
  recordHttpRequest(input: HttpRequestTelemetryInput): void;
  recordOutboxDelivery(input: OutboxDeliveryTelemetryInput): void;
  recordOutboxBacklog(input: OutboxBacklogTelemetryInput): void;
  setOutboxSinkBacklogSnapshot(
    sink: string,
    stats: Omit<OutboxBacklogTelemetryInput, 'sink' | 'tenantId'>
  ): void;
  log(level: StructuredLogInput['level'], event: string, fields?: Omit<StructuredLogInput, 'level' | 'event'>): void;
  extractContext(headers: Headers): Context;
  forceFlush(timeoutMs?: number): Promise<void>;
  shutdown(timeoutMs?: number): Promise<void>;
}

const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;

function normalizeOtlpBaseUrl(endpoint: string | undefined): string | undefined {
  if (!endpoint) return undefined;
  const trimmed = endpoint.trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/.*)?$/.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

function buildSampler(ratio: number | undefined): Sampler {
  if (ratio === undefined || !Number.isFinite(ratio) || ratio >= 1) {
    return new AlwaysOnSampler();
  }
  if (ratio <= 0) {
    return new AlwaysOffSampler();
  }
  return new TraceIdRatioBasedSampler(ratio);
}

/**
 * Wraps any `SpanExporter` so network/collector outages, throws, or hangs
 * beyond `timeoutMs` fail silently and never raise unhandled rejections or block OLTP work.
 */
function createFaultIsolatedSpanExporter(
  inner: SpanExporter,
  timeoutMs: number
): SpanExporter {
  return {
    export(spans: ReadableSpan[], resultCallback) {
      let settled = false;
      const done = (result: { code: number; error?: Error }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          resultCallback(result);
        } catch {
          // ignore callback failure
        }
      };

      const timer = setTimeout(() => {
        done({ code: 1 });
      }, timeoutMs);
      timer.unref?.();

      try {
        inner.export(spans, (res) => done(res));
      } catch {
        done({ code: 1 });
      }
    },
    async shutdown() {
      try {
        await raceTimeout(inner.shutdown(), timeoutMs);
      } catch {
        // ignore collector shutdown failure
      }
    },
    async forceFlush() {
      if (typeof inner.forceFlush === 'function') {
        try {
          await raceTimeout(inner.forceFlush(), timeoutMs);
        } catch {
          // ignore collector flush failure
        }
      }
    },
  };
}

function createFaultIsolatedMetricExporter(
  inner: OTLPMetricExporter,
  timeoutMs: number
): OTLPMetricExporter {
  const originalExport = inner.export.bind(inner);
  inner.export = (metrics, resultCallback) => {
    let settled = false;
    const done = (result: { code: number; error?: Error }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        resultCallback(result);
      } catch {
        // ignore callback failure
      }
    };

    const timer = setTimeout(() => {
      done({ code: 1 });
    }, timeoutMs);
    timer.unref?.();

    try {
      originalExport(metrics, (res) => done(res));
    } catch {
      done({ code: 1 });
    }
  };
  return inner;
}

async function raceTimeout(promise: Promise<void>, timeoutMs: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      promise.catch(() => {}),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function createOltpTelemetry(config: OltpTelemetryConfig = {}): OltpTelemetry {
  const serviceName = config.serviceName ?? 'files-api-oltp';
  const serviceVersion = config.serviceVersion ?? '0.1.0';
  const exportTimeoutMs = Math.max(100, config.exportTimeoutMs ?? 2_000);
  const metricExportIntervalMs = Math.max(100, config.metricExportIntervalMs ?? 15_000);
  const otlpBase = normalizeOtlpBaseUrl(config.otlpEndpoint);
  const logSink = config.logSink ?? ((line: string) => console.log(line));

  const resource = resourceFromAttributes({
    'service.name': serviceName,
    'service.version': serviceVersion,
  });

  const spanProcessors: SpanProcessor[] = [...(config.spanProcessors ?? [])];
  if (otlpBase) {
    const traceExporter = createFaultIsolatedSpanExporter(
      new OTLPTraceExporter({
        url: `${otlpBase}/v1/traces`,
        timeoutMillis: exportTimeoutMs,
      }),
      exportTimeoutMs
    );
    spanProcessors.push(
      new BatchSpanProcessor({
        exporter: traceExporter,
        exportTimeoutMillis: exportTimeoutMs,
        scheduledDelayMillis: Math.min(1_000, metricExportIntervalMs),
      })
    );
  }

  const metricReaders: MetricReader[] = [...(config.metricReaders ?? [])];
  if (otlpBase) {
    const metricExporter = createFaultIsolatedMetricExporter(
      new OTLPMetricExporter({
        url: `${otlpBase}/v1/metrics`,
        timeoutMillis: exportTimeoutMs,
      }),
      exportTimeoutMs
    );
    metricReaders.push(
      new PeriodicExportingMetricReader({
        exporter: metricExporter,
        exportIntervalMillis: metricExportIntervalMs,
        exportTimeoutMillis: exportTimeoutMs,
      })
    );
  }

  const tracerProvider = new TracerProvider({
    resource,
    sampler: buildSampler(config.traceSampleRatio),
    spanProcessors,
  });

  const meterProvider = new MeterProvider({
    resource,
    readers: metricReaders,
  });

  const tracer = tracerProvider.getTracer('files.api-oltp', serviceVersion);
  const meter = meterProvider.getMeter('files.api-oltp', serviceVersion);

  const httpRequestsCounter: Counter = meter.createCounter('oltp.http.requests', {
    description: 'Count of Enterprise OLTP HTTP requests by route template and status class',
  });
  const httpDurationHistogram: Histogram = meter.createHistogram('oltp.http.request.duration_ms', {
    description: 'Latency of Enterprise OLTP HTTP requests in milliseconds',
    unit: 'ms',
  });
  const outboxDeliveryCounter: Counter = meter.createCounter('oltp.outbox.deliveries', {
    description: 'Count of outbox dispatch attempts by sink and outcome',
  });
  const outboxDeliveryHistogram: Histogram = meter.createHistogram('oltp.outbox.delivery.duration_ms', {
    description: 'Latency of outbox dispatch attempts in milliseconds',
    unit: 'ms',
  });

  // Store latest backlog per (sink, tenant) internally and aggregate across
  // tenants per sink so one tenant finishing never erases another's backlog,
  // while keeping emitted metric labels strictly low-cardinality (`outbox.sink` only).
  const backlogBySinkTenant = new Map<
    string,
    Map<string, Omit<OutboxBacklogTelemetryInput, 'sink' | 'tenantId'>>
  >();
  const aggregateBacklogForSink = (sink: string) => {
    const byTenant = backlogBySinkTenant.get(sink);
    let pending = 0;
    let deadLetter = 0;
    let oldestPendingAgeMs = 0;
    if (byTenant) {
      for (const entry of byTenant.values()) {
        pending += entry.pending;
        deadLetter += entry.deadLetter;
        if (entry.pending + entry.processing > 0) {
          oldestPendingAgeMs = Math.max(oldestPendingAgeMs, entry.oldestPendingAgeMs);
        }
      }
    }
    return { pending, deadLetter, oldestPendingAgeMs };
  };

  const pendingGauge = meter.createObservableGauge('oltp.outbox.pending', {
    description: 'Pending outbox events awaiting delivery',
  });
  const deadLetterGauge = meter.createObservableGauge('oltp.outbox.dead_letter', {
    description: 'Dead-lettered outbox events',
  });
  const oldestAgeGauge = meter.createObservableGauge('oltp.outbox.oldest_pending_age_ms', {
    description: 'Age of oldest pending outbox event in milliseconds',
    unit: 'ms',
  });

  pendingGauge.addCallback((result) => {
    for (const sink of backlogBySinkTenant.keys()) {
      result.observe(aggregateBacklogForSink(sink).pending, sanitizeMetricLabels({ 'outbox.sink': sink }));
    }
  });
  deadLetterGauge.addCallback((result) => {
    for (const sink of backlogBySinkTenant.keys()) {
      result.observe(
        aggregateBacklogForSink(sink).deadLetter,
        sanitizeMetricLabels({ 'outbox.sink': sink })
      );
    }
  });
  oldestAgeGauge.addCallback((result) => {
    for (const sink of backlogBySinkTenant.keys()) {
      result.observe(
        aggregateBacklogForSink(sink).oldestPendingAgeMs,
        sanitizeMetricLabels({ 'outbox.sink': sink })
      );
    }
  });

  const enabled = spanProcessors.length > 0 || metricReaders.length > 0;

  return {
    enabled,
    tracer,
    meter,

    startSpan(
      name: string,
      attributes?: Record<string, unknown>,
      parentContext: Context = ROOT_CONTEXT,
      kind: SpanKind = SpanKind.INTERNAL
    ) {
      const safeAttrs = sanitizeTelemetryAttributes(attributes);
      const span = tracer.startSpan(
        sanitizeTelemetryString(name, 80),
        { kind, attributes: safeAttrs },
        parentContext
      );
      const context = trace.setSpan(parentContext, span);
      return { span, context };
    },

    recordExceptionSafe(span: Span, err: unknown) {
      try {
        const message =
          err instanceof Error
            ? sanitizeTelemetryString(err.message, 128)
            : sanitizeTelemetryString(String(err), 128);
        span.setStatus({ code: SpanStatusCode.ERROR, message });
      } catch {
        // Never allow telemetry failure to affect caller.
      }
    },

    recordHttpRequest(input: HttpRequestTelemetryInput) {
      try {
        const labels = sanitizeMetricLabels({
          'http.method': input.method,
          'http.route': input.routeTemplate,
          'http.status_class': httpStatusClass(input.statusCode),
        });
        httpRequestsCounter.add(1, labels);
        httpDurationHistogram.record(Math.max(0, input.durationMs), labels);
      } catch {
        // Telemetry errors must never break request handling.
      }
    },

    recordOutboxDelivery(input: OutboxDeliveryTelemetryInput) {
      try {
        const labels = sanitizeMetricLabels({
          'outbox.sink': input.sink,
          'outbox.outcome': input.outcome,
          ...(input.reason ? { 'outbox.reason': input.reason } : {}),
        });
        outboxDeliveryCounter.add(1, labels);
        outboxDeliveryHistogram.record(Math.max(0, input.durationMs), labels);
      } catch {
        // Telemetry errors must never break outbox delivery.
      }
    },

    recordOutboxBacklog(input: OutboxBacklogTelemetryInput) {
      try {
        const safeSink = sanitizeMetricLabels({ 'outbox.sink': input.sink })['outbox.sink'] ?? 'other';
        const tenantKey = input.tenantId ?? '__default__';
        let byTenant = backlogBySinkTenant.get(safeSink);
        if (!byTenant) {
          byTenant = new Map();
          backlogBySinkTenant.set(safeSink, byTenant);
        }
        byTenant.delete('__sink_total__');
        byTenant.set(tenantKey, {
          pending: Math.max(0, input.pending),
          processing: Math.max(0, input.processing),
          deadLetter: Math.max(0, input.deadLetter),
          oldestPendingAgeMs: Math.max(0, input.oldestPendingAgeMs),
        });
      } catch {
        // ignore
      }
    },

    setOutboxSinkBacklogSnapshot(sink, stats) {
      try {
        const safeSink = sanitizeMetricLabels({ 'outbox.sink': sink })['outbox.sink'] ?? 'other';
        const byTenant = new Map<string, Omit<OutboxBacklogTelemetryInput, 'sink' | 'tenantId'>>();
        byTenant.set('__sink_total__', {
          pending: Math.max(0, stats.pending),
          processing: Math.max(0, stats.processing),
          deadLetter: Math.max(0, stats.deadLetter),
          oldestPendingAgeMs: Math.max(0, stats.oldestPendingAgeMs),
        });
        backlogBySinkTenant.set(safeSink, byTenant);
      } catch {
        // ignore
      }
    },

    log(level, event, rest = {}) {
      try {
        const sanitized = sanitizeStructuredLogEntry({
          level,
          event,
          ...rest,
        });
        logSink(JSON.stringify(sanitized));
      } catch {
        // ignore log sink failure
      }
    },

    extractContext(headers: Headers): Context {
      const traceparent = headers.get('traceparent')?.trim();
      if (!traceparent) return ROOT_CONTEXT;
      const match = TRACEPARENT_RE.exec(traceparent);
      if (!match) return ROOT_CONTEXT;

      const version = match[1].toLowerCase();
      const traceId = match[2].toLowerCase();
      const spanId = match[3].toLowerCase();
      const flagsHex = match[4].toLowerCase();
      if (
        version === 'ff' ||
        traceId === '00000000000000000000000000000000' ||
        spanId === '0000000000000000'
      ) {
        return ROOT_CONTEXT;
      }

      const traceFlags = (Number.parseInt(flagsHex, 16) & 1) === 1 ? TraceFlags.SAMPLED : TraceFlags.NONE;
      return trace.setSpanContext(ROOT_CONTEXT, {
        traceId,
        spanId,
        traceFlags,
        isRemote: true,
      });
    },

    async forceFlush(timeoutMs = exportTimeoutMs): Promise<void> {
      await Promise.all([
        raceTimeout(tracerProvider.forceFlush({ timeoutMillis: timeoutMs }), timeoutMs),
        raceTimeout(meterProvider.forceFlush({ timeoutMillis: timeoutMs }), timeoutMs),
      ]);
    },

    async shutdown(timeoutMs = exportTimeoutMs): Promise<void> {
      await Promise.all([
        raceTimeout(tracerProvider.shutdown(), timeoutMs),
        raceTimeout(meterProvider.shutdown({ timeoutMillis: timeoutMs }), timeoutMs),
      ]);
    },
  };
}
