// The synthetic prober: one returning passkey user who signs in every
// PROBE_INTERVAL_SECONDS through the public URL (DNS, gateway, TLS, lab), and
// a check that the OIDC flow still reaches Keycloak's sign-in page.
//
// The lab's own metrics only see requests that reach it. The probe metrics here
// also see failures in front of it, which is why the SLO dashboard shows both.
// Runs on Node 24's built-in type stripping: `node src/main.ts`.

import { SoftAuthenticator } from "@authscope/engine/testing";
import { startTelemetry, probeMetrics, withProbeSpan } from "./telemetry.ts";

const TARGET = new URL(process.env.PROBE_TARGET ?? "https://authscope.localtest.me").origin;
const INTERVAL_MS = Number(process.env.PROBE_INTERVAL_SECONDS ?? 15) * 1000;
const TIMEOUT_MS = Number(process.env.PROBE_TIMEOUT_SECONDS ?? 10) * 1000;
const USERNAME = process.env.PROBE_USERNAME ?? "synthetic-prober";
/** Lab run the probe's steps are drawn under: open the lab with this run to watch. */
const RUN_ID = process.env.PROBE_RUN_ID ?? "synthetic-prober";

type Outcome = { ok: true } | { ok: false; reason: string; detail: string };

class ProbeFailure extends Error {
  readonly reason: string;
  constructor(reason: string, detail: string) {
    super(detail);
    this.reason = reason;
  }
}

let cookie = "";
let authenticator: SoftAuthenticator | undefined;

async function call<T = Record<string, unknown>>(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  let res: Response;
  try {
    res = await fetch(`${TARGET}${path}`, {
      method: init.method ?? (init.body === undefined ? "GET" : "POST"),
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: {
        "Content-Type": "application/json",
        Origin: TARGET,
        "User-Agent": "authscope-prober/0.1",
        ...(cookie ? { Cookie: cookie } : {}),
        ...init.headers,
      },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    });
  } catch (e) {
    throw classifyNetworkError(e);
  }
  const set = res.headers.get("set-cookie");
  if (set) cookie = set.split(";")[0]!;
  const text = await res.text();
  let body = {} as T;
  try {
    body = JSON.parse(text) as T;
  } catch {
    // Not JSON (a redirect or an HTML page); callers that care read res.
  }
  return { res, body, text };
}

function classifyNetworkError(e: unknown): ProbeFailure {
  const err = e as Error & { cause?: { code?: string; message?: string } };
  const code = err.cause?.code ?? err.name;
  if (err.name === "TimeoutError") return new ProbeFailure("timeout", `no answer within ${TIMEOUT_MS / 1000}s`);
  if (/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code ?? "")) return new ProbeFailure("tls", `${code}: ${err.cause?.message ?? err.message}`);
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return new ProbeFailure("dns", `${code}: ${err.cause?.message ?? err.message}`);
  return new ProbeFailure("network", `${code ?? "error"}: ${err.cause?.message ?? err.message}`);
}

async function register(headers: Record<string, string>) {
  const u = new URL(TARGET);
  // Kept only once the lab has stored the passkey: a registration cut off
  // halfway must not leave the prober holding a passkey the lab never saw.
  const fresh = await new SoftAuthenticator({ rpId: u.hostname, origin: u.origin }).init();
  const opts = await call<{ challenge: string; user: { id: string }; error?: string }>("/api/passkey/register/options", { body: { runId: RUN_ID, username: USERNAME }, headers });
  if (!opts.res.ok) throw new ProbeFailure(`http-${opts.res.status}`, `registration options: ${opts.body.error ?? opts.res.statusText}`);
  const response = await fresh.registrationJSON(opts.body.challenge, opts.body.user.id);
  const v = await call<{ error?: string }>("/api/passkey/register/verify", { body: { runId: RUN_ID, response }, headers });
  if (!v.res.ok) throw new ProbeFailure(`http-${v.res.status}`, `registration: ${v.body.error ?? v.res.statusText}`);
  authenticator = fresh;
  log("info", "registered a passkey for the returning-user probe");
}

/** A returning user: sign in with the passkey, read the session, sign out. */
async function passkeySignIn(headers: Record<string, string>): Promise<void> {
  if (!authenticator) await register(headers);
  const opts = await call<{ challenge: string; error?: string }>("/api/passkey/login/options", { body: { runId: RUN_ID }, headers });
  if (!opts.res.ok) throw new ProbeFailure(`http-${opts.res.status}`, `sign-in options: ${opts.body.error ?? opts.res.statusText}`);
  const response = await authenticator!.authenticationJSON(opts.body.challenge);
  const v = await call<{ verified?: boolean; error?: string }>("/api/passkey/login/verify", { body: { runId: RUN_ID, response }, headers });
  if (!v.res.ok) {
    // The lab keeps credentials in memory: after a restart it no longer knows
    // this passkey. Count the failure (real users hit it too), then re-register.
    const unknown = /not registered|unknown credential|no such credential/i.test(v.body.error ?? "");
    if (unknown) authenticator = undefined;
    throw new ProbeFailure(unknown ? "unknown-credential" : `http-${v.res.status}`, `sign-in: ${v.body.error ?? v.res.statusText}`);
  }
  const s = await call<{ signedIn?: boolean }>(`/api/session?run=${RUN_ID}`, { headers });
  if (!s.body.signedIn) throw new ProbeFailure("no-session", "signed in, but the session cookie didn't hold");
  await call("/api/session", { method: "DELETE", headers });
  cookie = "";
}

/** The OIDC flow's first leg: discovery works and Keycloak serves its sign-in page. */
async function oidcRedirect(headers: Record<string, string>): Promise<void> {
  const start = await call(`/api/oidc/start?run=${RUN_ID}`, { headers });
  const location = start.res.headers.get("location");
  if (start.res.status !== 302 || !location) throw new ProbeFailure(`http-${start.res.status}`, "no redirect to Keycloak: discovery may be failing");
  let page: Response;
  try {
    page = await fetch(location, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS), headers });
  } catch (e) {
    throw classifyNetworkError(e);
  }
  const html = await page.text();
  if (page.status !== 200 || !/kc-form-login|login-actions\/authenticate/.test(html)) {
    throw new ProbeFailure(`idp-http-${page.status}`, "Keycloak didn't serve its sign-in page");
  }
}

const PROBES = {
  "passkey-signin": passkeySignIn,
  "oidc-redirect": oidcRedirect,
} as const;

async function runOnce() {
  for (const [name, probe] of Object.entries(PROBES)) {
    const started = performance.now();
    const outcome: Outcome = await withProbeSpan(name, async (headers) => {
      try {
        await probe(headers);
        return { ok: true } as const;
      } catch (e) {
        const f = e instanceof ProbeFailure ? e : new ProbeFailure("error", (e as Error).message);
        return { ok: false, reason: f.reason, detail: f.message } as const;
      }
    });
    const seconds = (performance.now() - started) / 1000;
    probeMetrics.record(name, outcome.ok ? "success" : "failure", outcome.ok ? "none" : outcome.reason, seconds);
    if (outcome.ok) log("info", `${name} ok`, { seconds: Number(seconds.toFixed(3)) });
    else log("warn", `${name} failed`, { reason: outcome.reason, detail: outcome.detail, seconds: Number(seconds.toFixed(3)) });
  }
}

function log(level: "info" | "warn", msg: string, extra: Record<string, unknown> = {}) {
  console.log(JSON.stringify({ time: new Date().toISOString(), level, msg, target: TARGET, ...extra }));
}

const telemetry = startTelemetry();
let stopping = false;
for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.once(signal, () => {
    stopping = true;
    void telemetry.shutdown().finally(() => process.exit(0));
  });
}

log("info", "prober started", { intervalSeconds: INTERVAL_MS / 1000, runId: RUN_ID });
while (!stopping) {
  const next = Date.now() + INTERVAL_MS;
  await runOnce();
  await new Promise((r) => setTimeout(r, Math.max(0, next - Date.now())));
}
