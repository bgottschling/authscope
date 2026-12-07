// Probe metrics and spans. Each probe gets a span whose context rides on the
// probe's requests as a W3C traceparent header, so Tempo shows the prober's
// call and the lab's handling of it as one trace.

import { SpanStatusCode, context, metrics, propagation, trace } from "@opentelemetry/api";
import { startNodeSdk } from "@opentelemetry/sdk-node";

export function startTelemetry(): { shutdown(): Promise<void> } {
  if (!process.env.OTEL_EXPORTER_OTLP_ENDPOINT) return { shutdown: async () => {} };
  return startNodeSdk({
    resourceAttributes: { "service.name": process.env.OTEL_SERVICE_NAME ?? "authscope-prober" },
  });
}

const meter = metrics.getMeter("authscope-prober");
const tracer = trace.getTracer("authscope-prober");

const runs = meter.createCounter("authscope_probe_runs", {
  description: "Synthetic probe runs by probe, outcome and failure reason",
});
const duration = meter.createHistogram("authscope_probe_duration", {
  description: "Wall time of one synthetic probe run",
  unit: "s",
  advice: { explicitBucketBoundaries: [0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 8, 13] },
});

export const probeMetrics = {
  record(probe: string, outcome: "success" | "failure", reason: string, seconds: number) {
    runs.add(1, { probe, outcome, reason });
    duration.record(seconds, { probe, outcome });
  },
};

/** Runs a probe inside a span and hands it the headers that carry the span's context. */
export async function withProbeSpan<T extends { ok: boolean; reason?: string; detail?: string }>(
  name: string,
  fn: (headers: Record<string, string>) => Promise<T>,
): Promise<T> {
  return tracer.startActiveSpan(`probe ${name}`, async (span) => {
    const headers: Record<string, string> = {};
    propagation.inject(context.active(), headers);
    try {
      const result = await fn(headers);
      if (result.ok) span.setStatus({ code: SpanStatusCode.OK });
      else {
        span.setStatus({ code: SpanStatusCode.ERROR, message: result.detail });
        span.setAttribute("probe.failure_reason", result.reason ?? "unknown");
      }
      return result;
    } finally {
      span.end();
    }
  });
}
