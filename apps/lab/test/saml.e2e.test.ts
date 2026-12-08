// End-to-end: SAML through the lab's mock IdP, which asks for no password, so
// this runs anywhere, the cluster included. It walks the redirects and forms
// a browser would, then runs the attacks against the SP's checks.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test

import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB ? describe : describe.skip;
const newRun = () => `saml-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

const SAFE = { requireSignature: true, signedElementOnly: true, fullNameIdText: true, replayCache: true, checkAudience: true, checkTime: true, pinnedKey: true, allowUnsolicited: false };
type Settings = typeof SAFE;

const field = (html: string, name: string) => html.match(new RegExp(`name="${name}" value="([^"]*)"`))?.[1]?.replace(/&amp;/g, "&").replace(/&quot;/g, '"') ?? "";

/** A browser: keeps cookies, follows no redirects on its own. */
class Browser {
  jar = new Map<string, string>();

  private remember(r: Response) {
    for (const c of r.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const [k, ...v] = pair!.split("=");
      if (/max-age=0/i.test(c) || v.join("=") === "") this.jar.delete(k!);
      else this.jar.set(k!, v.join("="));
    }
  }

  private headers(extra: Record<string, string> = {}) {
    const cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
    return { ...(cookie ? { Cookie: cookie } : {}), ...extra };
  }

  async get(url: string) {
    const u = new URL(url, LAB);
    const r = await fetch(`${LAB}${u.pathname}${u.search}`, { redirect: "manual", headers: this.headers() });
    this.remember(r);
    return { status: r.status, location: r.headers.get("location") ?? undefined, text: await r.text() };
  }

  async form(url: string, data: Record<string, string>, origin = LAB!) {
    const u = new URL(url, LAB);
    const r = await fetch(`${LAB}${u.pathname}`, {
      method: "POST",
      redirect: "manual",
      headers: this.headers({ "Content-Type": "application/x-www-form-urlencoded", Origin: origin }),
      body: new URLSearchParams(data).toString(),
    });
    this.remember(r);
    return { status: r.status, text: await r.text() };
  }

  async json<T = Record<string, unknown>>(path: string, body?: unknown, method = "POST") {
    const r = await fetch(`${LAB}${path}`, {
      method,
      headers: this.headers({ "Content-Type": "application/json", Origin: LAB! }),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.remember(r);
    return { status: r.status, body: (await r.json().catch(() => ({}))) as T & { error?: string } };
  }
}

/** Walks a sign-in: the SP's redirect (or the IdP-initiated start), the mock IdP's page, its auto-posted form, the ACS. */
async function signIn(b: Browser, run: string, opts: { nameId?: string; idpInitiated?: boolean; settings?: Partial<Settings> } = {}) {
  await b.json("/api/saml/settings", { runId: run, settings: { ...SAFE, ...opts.settings } });
  const start = await b.get(opts.idpInitiated ? `/api/saml/idp-initiated?run=${run}` : `/api/saml/start?run=${run}&idp=mock`);
  expect(start.status).toBe(302);
  const login = await b.get(start.location!);
  expect(login.text).toContain("Lab IdP (mock)");
  const posted = await b.form("/api/saml/mock-idp/sso", { SAMLRequest: field(login.text, "SAMLRequest"), RelayState: field(login.text, "RelayState"), nameId: opts.nameId ?? "alice" });
  const samlResponse = field(posted.text, "SAMLResponse");
  expect(samlResponse).not.toBe("");
  // The IdP's page posts to the ACS from the IdP's origin: no same-origin check there.
  const acs = await b.form("/api/saml/acs", { SAMLResponse: samlResponse, RelayState: field(posted.text, "RelayState") }, "https://some-idp.example");
  return { acs, samlResponse, relayState: field(posted.text, "RelayState") };
}

const attack = (run: string, attack: string, settings: Partial<Settings> = {}) =>
  new Browser().json<{ accepted: boolean; subject?: string; takenOver: boolean; refusedBy?: string }>("/api/saml/attack", { runId: run, attack, settings: { ...SAFE, ...settings } });

suite("SAML: sign in through the mock IdP", () => {
  it("SP-initiated: the request, the signed response, a session", { timeout: 20_000 }, async () => {
    const run = newRun();
    const b = new Browser();
    const { acs, samlResponse, relayState } = await signIn(b, run);
    expect(acs.status).toBe(200);
    expect(acs.text).toContain("Signed in as alice");
    expect((await b.json<{ signedIn: boolean; method: string; subject: string }>("/api/session", undefined, "GET")).body).toMatchObject({ signedIn: true, method: "saml", subject: "alice" });

    // The same response again: its request was answered, so it's refused.
    const again = await new Browser().form("/api/saml/acs", { SAMLResponse: samlResponse, RelayState: relayState });
    expect(again.status).toBe(400);
    expect(again.text).toContain("names no request");
  });

  it("IdP-initiated: refused by default, accepted when allowed, and the replay cache stops a copy", { timeout: 20_000 }, async () => {
    const run = newRun();
    const refused = await signIn(new Browser(), run, { idpInitiated: true });
    expect(refused.acs.status).toBe(400);
    expect(refused.acs.text).toContain("unsolicited");

    const ok = await signIn(new Browser(), run, { idpInitiated: true, settings: { allowUnsolicited: true } });
    expect(ok.acs.status).toBe(200);
    const replayed = await new Browser().form("/api/saml/acs", { SAMLResponse: ok.samlResponse, RelayState: ok.relayState });
    expect(replayed.status).toBe(400);
    expect(replayed.text).toContain("already used");

    const r = await attack(run, "replay", { allowUnsolicited: true, replayCache: false });
    expect(r.body).toMatchObject({ accepted: true, takenOver: true });
  });
});

suite("SAML: attacks against the SP's checks", () => {
  const run = newRun();
  const cases: [string, keyof Settings, string][] = [
    ["unsigned", "requireSignature", "The assertion is signed"],
    ["wrap", "signedElementOnly", "The SP reads the assertion the signature covers"],
    ["own-key", "pinnedKey", "The assertion is signed"],
  ];

  for (const [name, setting, refusedAt] of cases) {
    it(`${name}: refused with the check on, admin gets in with ${setting} off`, { timeout: 20_000 }, async () => {
      const safe = await attack(run, name);
      expect(safe.body).toMatchObject({ accepted: false, takenOver: false, refusedBy: refusedAt });
      const open = await attack(run, name, { [setting]: false });
      expect(open.body).toMatchObject({ accepted: true, subject: "admin", takenOver: true });
    });
  }

  it("comment in NameID: read whole it's admin.evil; read to the comment it's admin (SAML-03)", { timeout: 20_000 }, async () => {
    expect((await attack(run, "comment")).body).toMatchObject({ accepted: true, subject: "admin.evil", takenOver: false });
    expect((await attack(run, "comment", { fullNameIdText: false })).body).toMatchObject({ subject: "admin", takenOver: true });
  });

  it("another app's assertion: refused by audience, and by unsolicited too (SAML-05)", { timeout: 20_000 }, async () => {
    expect((await attack(run, "audience")).body).toMatchObject({ accepted: false, refusedBy: "Meant for this SP" });
    expect((await attack(run, "audience", { checkAudience: false })).body).toMatchObject({ accepted: false, refusedBy: "Answers a request this SP sent" });
    expect((await attack(run, "audience", { checkAudience: false, allowUnsolicited: true })).body).toMatchObject({ accepted: true, takenOver: true });
  });

  it("an expired copy: refused by the time check (SAML-06)", { timeout: 20_000 }, async () => {
    const r = newRun();
    await signIn(new Browser(), r, { idpInitiated: true, settings: { allowUnsolicited: true } });
    expect((await attack(r, "expired", { allowUnsolicited: true })).body).toMatchObject({ accepted: false, refusedBy: "Inside its time window" });
    expect((await attack(r, "expired", { allowUnsolicited: true, checkTime: false, replayCache: false })).body).toMatchObject({ accepted: true });
  });

  it("a DOCTYPE is refused before parsing, whatever the settings", { timeout: 20_000 }, async () => {
    const off = Object.fromEntries(Object.keys(SAFE).map((k) => [k, false]));
    expect((await attack(run, "xxe", off)).body).toMatchObject({ accepted: false, refusedBy: "No DOCTYPE (no external entities)" });
  });

  it("replay needs a response to copy", async () => {
    expect((await attack(newRun(), "replay")).status).toBe(409);
  });
});
