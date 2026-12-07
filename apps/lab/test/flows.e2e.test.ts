// End-to-end: drives the running lab over HTTP with a software authenticator.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test
// Skipped when LAB_URL isn't set.

import { SoftAuthenticator } from "@authscope/engine/testing";
import { beforeAll, describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB ? describe : describe.skip;

let cookie = "";
const runId = process.env.E2E_RUN_ID ?? `e2e-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

async function call<T = Record<string, unknown>>(path: string, body?: unknown, method = "POST") {
  const r = await fetch(`${LAB}${path}`, {
    method,
    headers: { "Content-Type": "application/json", Origin: LAB!, ...(cookie ? { Cookie: cookie } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const set = r.headers.get("set-cookie");
  if (set) cookie = set.split(";")[0]!;
  return { status: r.status, body: (await r.json().catch(() => ({}))) as T };
}

async function events(): Promise<{ label: string; status?: string; kind: string }[]> {
  const ctrl = new AbortController();
  const r = await fetch(`${LAB}/api/events?run=${runId}`, { signal: ctrl.signal });
  const reader = r.body!.getReader();
  let text = "";
  const deadline = Date.now() + 1500;
  while (Date.now() < deadline) {
    const chunk = await Promise.race([reader.read(), new Promise<null>((res) => setTimeout(() => res(null), 300))]);
    if (!chunk || chunk.done) break;
    text += new TextDecoder().decode(chunk.value);
  }
  ctrl.abort();
  return text
    .split("\n\n")
    .filter((b) => b.includes("event: flow"))
    .map((b) => JSON.parse(b.split("\n").find((l) => l.startsWith("data: "))!.slice(6)));
}

suite("lab flows over HTTP", () => {
  let auth: SoftAuthenticator;

  beforeAll(async () => {
    const u = new URL(LAB!);
    auth = await new SoftAuthenticator({ rpId: u.hostname, origin: u.origin }).init();
  });

  it("registers a passkey", async () => {
    const opts = await call<{ challenge: string; user: { id: string } }>("/api/passkey/register/options", { runId, username: `e2e${Date.now() % 100000}` });
    expect(opts.status).toBe(200);
    const response = await auth.registrationJSON(opts.body.challenge, opts.body.user.id);
    const v = await call("/api/passkey/register/verify", { runId, response });
    expect(v.status, JSON.stringify(v.body)).toBe(200);
  });

  it("rejects a replayed registration: the challenge was already used", async () => {
    await call("/api/passkey/register/options", { runId, username: "e2e-replay" });
    const v = await call<{ error: string }>("/api/passkey/register/verify", { runId, attack: "replay" });
    expect(v.status).toBe(400);
    expect(v.body.error).toMatch(/already used/);
  });

  it("signs in with the passkey and gets a session cookie", async () => {
    const opts = await call<{ challenge: string }>("/api/passkey/login/options", { runId });
    const response = await auth.authenticationJSON(opts.body.challenge);
    const v = await call<{ verified: boolean }>("/api/passkey/login/verify", { runId, response });
    expect(v.status, JSON.stringify(v.body)).toBe(200);
    expect(cookie).toMatch(/authscope=/);
    const s = await call<{ signedIn: boolean; method: string }>("/api/session", undefined, "GET");
    expect(s.body).toMatchObject({ signedIn: true, method: "passkey" });
  });

  it("phishing: the relayed sign-in is rejected", async () => {
    const opts = await call<{ challenge: string }>("/api/passkey/login/options", { runId });
    const response = await auth.authenticationJSON(opts.body.challenge);
    const v = await call<{ error: string }>("/api/passkey/login/verify", { runId, response, attack: "phishing" });
    expect(v.status).toBe(401);
    expect(v.body.error).toMatch(/look-alike/);
  });

  it("allows a sensitive action right after a verified sign-in", async () => {
    const v = await call("/api/session/sensitive", { runId });
    expect(v.status).toBe(200);
  });

  it("binds a verified claim to the passkey, and flags an unbound one", async () => {
    expect((await call("/api/verifier", { runId })).status).toBe(200);
    let opts = await call<{ challenge: string }>("/api/passkey/login/options", { runId });
    let v = await call<{ verifiedPerson: boolean }>("/api/passkey/login/verify", { runId, response: await auth.authenticationJSON(opts.body.challenge) });
    expect(v.body.verifiedPerson).toBe(true);

    expect((await call("/api/verifier", { runId, attack: "unbound" })).status).toBe(200);
    opts = await call<{ challenge: string }>("/api/passkey/login/options", { runId });
    v = await call<{ verifiedPerson: boolean }>("/api/passkey/login/verify", { runId, response: await auth.authenticationJSON(opts.body.challenge) });
    expect(v.body.verifiedPerson).toBe(false);
  });

  it("cookie replay works, which is the lesson", async () => {
    const v = await call<{ replayed: boolean }>("/api/session/replay", { runId });
    expect(v.body.replayed).toBe(true);
  });

  it("streamed every step as an event", async () => {
    const list = await events();
    const labels = list.map((e) => e.label);
    expect(labels).toContain("Passkey registered");
    expect(labels.some((l) => l.startsWith("Rejected: the challenge was already used"))).toBe(true);
    expect(labels.some((l) => l.startsWith("Look-alike site relays"))).toBe(true);
    expect(labels.some((l) => l.includes("a verified person"))).toBe(true);
    expect(labels.some((l) => l.includes("device only"))).toBe(true);
    expect(list.filter((e) => e.kind === "attack").length).toBeGreaterThanOrEqual(4);
  });

  it("refuses cross-origin POSTs", async () => {
    const r = await fetch(`${LAB}/api/passkey/login/options`, { method: "POST", headers: { "Content-Type": "application/json", Origin: "https://evil.example" }, body: JSON.stringify({ runId }) });
    expect(r.status).toBe(403);
  });
});
