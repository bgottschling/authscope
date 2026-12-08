// End-to-end: the OIDC code flow with PKCE, against the lab's Keycloak.
//   LAB_URL=https://authscope.localtest.me pnpm --filter @authscope/lab test
// The sign-in steps also need the demo user's credentials (from
// .secrets/lab-credentials.txt) in KEYCLOAK_USER and KEYCLOAK_PASSWORD;
// without them only the redirect and the sign-in page are checked.

import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const USER = process.env.KEYCLOAK_USER;
const PASSWORD = process.env.KEYCLOAK_PASSWORD;
// LAB_OIDC=0 turns these off where no Keycloak runs (CI).
const OIDC = LAB && process.env.LAB_OIDC !== "0";
const suite = OIDC ? describe : describe.skip;
const signInSuite = OIDC && USER && PASSWORD ? describe : describe.skip;

type FlowEvent = { label: string; status?: string; kind: string; checks?: { id: string; status: string; ruleId?: string }[] };

const newRun = () => `oidc-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

/** A cookie jar per host, enough for Keycloak's login cookies and the lab's session. */
class Jar {
  private jars = new Map<string, Map<string, string>>();
  header(url: string): Record<string, string> {
    const jar = this.jars.get(new URL(url).host);
    return jar?.size ? { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } : {};
  }
  store(url: string, res: Response) {
    const host = new URL(url).host;
    const jar = this.jars.get(host) ?? new Map<string, string>();
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const i = pair!.indexOf("=");
      jar.set(pair!.slice(0, i).trim(), pair!.slice(i + 1).trim());
    }
    this.jars.set(host, jar);
  }
  has(url: string, name: RegExp) {
    return [...(this.jars.get(new URL(url).host)?.keys() ?? [])].some((k) => name.test(k));
  }
}

async function get(jar: Jar, url: string) {
  const res = await fetch(url, { redirect: "manual", headers: jar.header(url) });
  jar.store(url, res);
  return res;
}

async function events(runId: string): Promise<FlowEvent[]> {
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

const unescapeHtml = (s: string) => s.replaceAll("&amp;", "&").replaceAll("&quot;", '"').replaceAll("&#39;", "'");

/** Starts the flow, follows the redirect to Keycloak, and returns the sign-in page. */
async function startFlow(jar: Jar, runId: string, attack?: string, intent?: "register") {
  const start = await get(jar, `${LAB}/api/oidc/start?run=${runId}${attack ? `&attack=${attack}` : ""}${intent ? `&intent=${intent}` : ""}`);
  expect(start.status).toBe(302);
  const authorize = start.headers.get("location")!;
  const page = await get(jar, authorize);
  return { authorize: new URL(authorize), page, html: await page.text() };
}

/** Posts the demo user's credentials to Keycloak's form and returns the callback URL it redirects to. */
async function signIn(jar: Jar, html: string): Promise<string> {
  const action = unescapeHtml(/<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(html)?.[1] ?? /action="([^"]*login-actions\/authenticate[^"]*)"/.exec(html)![1]!);
  const res = await fetch(action, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...jar.header(action) },
    body: new URLSearchParams({ username: USER!, password: PASSWORD!, credentialId: "" }),
  });
  jar.store(action, res);
  expect(res.status, "Keycloak should redirect back after a good sign-in").toBe(302);
  return res.headers.get("location")!;
}

suite("OIDC: authorization request", () => {
  it("redirects to Keycloak with PKCE S256, state and nonce", async () => {
    const runId = newRun();
    const jar = new Jar();
    const { authorize, page, html } = await startFlow(jar, runId);
    const p = authorize.searchParams;
    expect(authorize.pathname).toMatch(/\/realms\/authscope\/protocol\/openid-connect\/auth$/);
    expect(p.get("response_type")).toBe("code");
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(p.get("state")).toBeTruthy();
    expect(p.get("nonce")).toBeTruthy();
    expect(p.get("redirect_uri")).toBe(`${LAB}/api/oidc/callback`);
    expect(page.status).toBe(200);
    expect(html).toMatch(/kc-form-login|login-actions\/authenticate/);

    const list = await events(runId);
    const redirect = list.find((e) => e.label === "302 to Keycloak's authorization endpoint")!;
    expect(redirect.status).toBe("pass");
    expect(redirect.checks!.filter((c) => c.status === "fail")).toEqual([]);
  });

  it("opens Keycloak's sign-up form with prompt=create", async () => {
    const runId = newRun();
    const { authorize, page, html } = await startFlow(new Jar(), runId, undefined, "register");
    expect(authorize.searchParams.get("prompt")).toBe("create");
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(page.status).toBe(200);
    expect(html).toMatch(/kc-register-form/);

    const list = await events(runId);
    expect(list.find((e) => e.label === "302 to Keycloak's authorization endpoint with prompt=create")?.status).toBe("pass");
    expect(list.some((e) => e.label === "GET /auth?prompt=create: Keycloak shows its sign-up form")).toBe(true);
  });

  it("refuses a callback with a state it never issued", async () => {
    const r = await fetch(`${LAB}/api/oidc/callback?state=forged&code=abc`);
    expect(await r.text()).toMatch(/OIDC-02/);
  });
});

signInSuite("OIDC: sign-in and attacks (needs KEYCLOAK_USER and KEYCLOAK_PASSWORD)", () => {
  it("signs in, validates the ID token, and sets a session", async () => {
    const runId = newRun();
    const jar = new Jar();
    const { html } = await startFlow(jar, runId);
    const callback = await signIn(jar, html);
    expect(callback.startsWith(`${LAB}/api/oidc/callback?`)).toBe(true);
    const done = await get(jar, callback);
    expect(await done.text()).toMatch(/Signed in as/);
    expect(jar.has(LAB!, /authscope$/)).toBe(true);

    const list = await events(runId);
    const validation = list.find((e) => e.label === "Validates the ID token")!;
    expect(validation.checks!.filter((c) => c.status === "fail")).toEqual([]);
    expect(list.some((e) => e.label.startsWith("Signed in as"))).toBe(true);
  });

  it("stolen code: the token endpoint refuses it without the PKCE verifier", async () => {
    const runId = newRun();
    const jar = new Jar();
    const { html } = await startFlow(jar, runId, "stolen-code");
    await get(jar, await signIn(jar, html));
    const list = await events(runId);
    const refusal = list.find((e) => e.label.includes("the token endpoint refuses the code"));
    expect(refusal, list.map((e) => e.label).join("\n")).toBeDefined();
    expect(refusal!.status).toBe("pass");
    expect(list.some((e) => e.label.includes("tokens issued to the attacker"))).toBe(false);
  });

  it("edited ID token: rejected on its signature", async () => {
    const runId = newRun();
    const jar = new Jar();
    const { html } = await startFlow(jar, runId, "edit-token");
    await get(jar, await signIn(jar, html));
    const list = await events(runId);
    const rejected = list.find((e) => e.label.startsWith("Rejected: the edited token"))!;
    expect(rejected.status).toBe("pass");
    expect(rejected.checks!.some((c) => c.id === "signature" && c.status === "fail")).toBe(true);
  });
});
