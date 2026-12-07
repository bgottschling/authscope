// Next.js calls register() once per server start. Telemetry turns on only
// when an OTLP endpoint is set (it is in the cluster).
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.OTEL_EXPORTER_OTLP_ENDPOINT) {
    const { startTelemetry } = await import("./src/lib/otel-node");
    startTelemetry();
  }
}
