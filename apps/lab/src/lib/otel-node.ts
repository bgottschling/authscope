// Starts the OpenTelemetry SDK from OTEL_* environment variables:
// OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_SERVICE_NAME, OTEL_METRIC_EXPORT_INTERVAL.
import { TraceFlags, trace, type Attributes, type Context } from "@opentelemetry/api";
import { startNodeSdk } from "@opentelemetry/sdk-node";

// SamplingDecision values from @opentelemetry/sdk-trace.
const NOT_RECORD = 0;
const RECORD_AND_SAMPLED = 2;

/** Paths too noisy to trace: the kubelet probes /api/health every few seconds. */
const UNTRACED = ["/api/health", "/api/ready"];

/**
 * Parent-based, except that root spans for probe requests are dropped. Next names
 * its request span after the method alone at start, so match on http.target.
 */
const dropProbes = {
  shouldSample(ctx: Context, _traceId: string, _name: string, _kind: number, attributes: Attributes) {
    const parent = trace.getSpanContext(ctx);
    if (parent) return { decision: parent.traceFlags & TraceFlags.SAMPLED ? RECORD_AND_SAMPLED : NOT_RECORD };
    const target = String(attributes["http.target"] ?? attributes["url.path"] ?? "");
    return { decision: UNTRACED.some((p) => target === p || target.startsWith(`${p}?`)) ? NOT_RECORD : RECORD_AND_SAMPLED };
  },
  toString: () => "DropProbes",
};

export function startTelemetry() {
  const sdk = startNodeSdk({
    resourceAttributes: { "service.name": process.env.OTEL_SERVICE_NAME ?? "authscope-lab" },
    sampler: dropProbes,
  });
  process.once("SIGTERM", () => {
    sdk.shutdown().finally(() => process.exit(0));
  });
}
