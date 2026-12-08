// Next.js calls register() once per server start.
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;

  // Telemetry turns on only when an OTLP endpoint is set (it is in the cluster).
  if (process.env.OTEL_EXPORTER_OTLP_ENDPOINT) {
    const { startTelemetry } = await import("./lib/otel-node");
    startTelemetry();
  }

  // Bring the schema up to date at start, not on the first request. A failure
  // here isn't fatal: readiness reports it, and the next request retries.
  const { ready } = await import("./lib/db");
  ready().catch((e: Error) => console.error(JSON.stringify({ level: "error", msg: "database migration failed", error: e.message })));
}
