// Starts the OpenTelemetry SDK from OTEL_* environment variables:
// OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_SERVICE_NAME, OTEL_METRIC_EXPORT_INTERVAL.
import { startNodeSdk } from "@opentelemetry/sdk-node";

export function startTelemetry() {
  const sdk = startNodeSdk({
    resourceAttributes: { "service.name": process.env.OTEL_SERVICE_NAME ?? "authscope-lab" },
  });
  process.once("SIGTERM", () => {
    sdk.shutdown().finally(() => process.exit(0));
  });
}
