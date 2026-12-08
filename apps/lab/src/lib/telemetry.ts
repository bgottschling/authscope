// Spans and metrics for each auth step. With no OpenTelemetry SDK registered
// (local dev without a collector) these calls are no-ops.

import { metrics, trace, SpanStatusCode, type Attributes } from "@opentelemetry/api";

const tracer = trace.getTracer("authscope-lab");
const meter = metrics.getMeter("authscope-lab");

const attempts = meter.createCounter("authscope_signin_attempts", {
  description: "Sign-in attempts by method and outcome",
});
const duration = meter.createHistogram("authscope_signin_duration", {
  description: "Time from options to a verified sign-in",
  unit: "s",
  advice: { explicitBucketBoundaries: [0.25, 0.5, 1, 2, 3, 5, 8, 13, 20, 30, 60] },
});

/** Runs one auth step inside a span, so each step shows up in Tempo. */
export async function step<T>(name: string, attributes: Attributes, fn: () => Promise<T>): Promise<T> {
  return tracer.startActiveSpan(name, { attributes }, async (span) => {
    try {
      const result = await fn();
      span.setStatus({ code: SpanStatusCode.OK });
      return result;
    } catch (e) {
      span.recordException(e as Error);
      span.setStatus({ code: SpanStatusCode.ERROR, message: (e as Error).message });
      throw e;
    } finally {
      span.end();
    }
  });
}

export function markFailed(reason: string) {
  const span = trace.getActiveSpan();
  span?.setStatus({ code: SpanStatusCode.ERROR, message: reason });
  span?.setAttribute("authscope.failure", reason);
}

/**
 * Records one finished sign-in for the SLOs: success rate and p95 duration.
 * "rejected" is the user's mistake (a wrong password), not the service's: the
 * success-rate SLO leaves it out.
 */
export function recordSignIn(method: "passkey" | "oidc" | "password" | "totp" | "email" | "sms" | "saml", outcome: "success" | "failure" | "rejected", seconds?: number, attack?: string) {
  const attrs = { method, outcome, attack: attack ?? "none" };
  attempts.add(1, attrs);
  if (seconds !== undefined && outcome === "success") duration.record(seconds, { method });
}
