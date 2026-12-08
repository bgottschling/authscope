// End-to-end: email codes, magic links and password reset, with mail read
// back from the run's inbox (Mailpit behind the lab's /api/inbox).
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test
// Skipped when LAB_URL isn't set, with LAB_PASSWORD=0 (the accounts have
// passwords), or with LAB_MAIL=0 (no mail catcher).

import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB && process.env.LAB_PASSWORD !== "0" && process.env.LAB_MAIL !== "0" ? describe : describe.skip;
const newRun = () => `mail-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
const strong = () => `e2e ${crypto.randomUUID()} passphrase`;

/** A browser: keeps every cookie, follows no redirects, and can post forms. */
class Client {
  jar = new Map<string, string>();
  readonly run: string;
  constructor(run: string) {
    this.run = run;
  }

  private remember(r: Response) {
    for (const c of r.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const [k, ...v] = pair!.split("=");
      if (/max-age=0/i.test(c) || v.join("=") === "") this.jar.delete(k!);
      else this.jar.set(k!, v.join("="));
    }
  }

  private cookie() {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  async call<T = Record<string, unknown>>(path: string, body?: unknown, method = "POST", headers: Record<string, string> = {}) {
    const r = await fetch(`${LAB}${path}`, {
      method,
      headers: { "Content-Type": "application/json", Origin: LAB!, ...(this.jar.size ? { Cookie: this.cookie() } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    this.remember(r);
    return { status: r.status, body: (await r.json().catch(() => ({}))) as T & { error?: string } };
  }

  /** Opens a URL as a browser would on a click: a GET, no redirects followed. */
  async open(url: string) {
    const u = new URL(url);
    const r = await fetch(`${LAB}${u.pathname}${u.search}`, { redirect: "manual", headers: this.jar.size ? { Cookie: this.cookie() } : {} });
    this.remember(r);
    return { status: r.status, location: r.headers.get("location"), text: await r.text() };
  }

  /** Presses the link page's button: a form POST. */
  async press(token: string) {
    const r = await fetch(`${LAB}/api/email/link/consume`, {
      method: "POST",
      redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: LAB!, ...(this.jar.size ? { Cookie: this.cookie() } : {}) },
      body: new URLSearchParams({ token }).toString(),
    });
    this.remember(r);
    return { status: r.status, text: await r.text() };
  }

  session() {
    return this.call<{ signedIn: boolean; method?: string; subject?: string }>("/api/session", undefined, "GET");
  }
}

interface Mail {
  id: string;
  to: string[];
  subject: string;
  text: string;
}

/** Waits for a new message to this account whose text matches, and returns the match. */
async function mail(run: string, username: string, pattern: RegExp, seen = new Set<string>()): Promise<{ m: Mail; match: RegExpMatchArray }> {
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    const r = (await (await fetch(`${LAB}/api/inbox?run=${run}`)).json()) as { messages: Mail[] };
    for (const m of r.messages) {
      if (seen.has(m.id) || !m.to.some((t) => t.startsWith(`${username}@`))) continue;
      const match = m.text.match(pattern);
      if (match) {
        seen.add(m.id);
        return { m, match };
      }
    }
    await new Promise((res) => setTimeout(res, 250));
  }
  throw new Error(`no mail to ${username} matching ${pattern}`);
}

const CODE = /\b(\d{6})\b/;
const LINK = /https?:\/\/\S+\/api\/email\/link\/open\?token=([A-Za-z0-9_-]+)/;
const RESET = /(https?:\/\/[^\s/]+)\/reset\?token=([A-Za-z0-9_-]+)/;

async function account(run: string, username: string, password = strong()) {
  const c = new Client(run);
  expect((await c.call("/api/password/register", { runId: run, username, password })).status).toBe(201);
  return password;
}

async function events(run: string): Promise<{ label: string; status?: string; checks?: { id: string; status: string; ruleId?: string }[] }[]> {
  const ctrl = new AbortController();
  const r = await fetch(`${LAB}/api/events?run=${run}`, { signal: ctrl.signal });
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

suite("Email codes", () => {
  const run = newRun();

  it("emails a code that signs in once, and answers the same for unknown addresses", { timeout: 20_000 }, async () => {
    await account(run, "coder");
    const c = new Client(run);
    expect((await c.call("/api/email/code", { runId: run, email: "coder" })).status).toBe(202);
    expect((await c.call("/api/email/code", { runId: run, email: "nobody" })).status).toBe(202);
    expect((await c.call("/api/email/code", { runId: run, email: "nobody", leaky: true })).status).toBe(404);

    const { match } = await mail(run, "coder", CODE);
    expect((await c.call("/api/email/code/verify", { runId: run, email: "coder", code: "000000" === match[1] ? "000001" : "000000" })).status).toBe(401);
    const ok = await c.call<{ user: string }>("/api/email/code/verify", { runId: run, email: "coder", code: match[1] });
    expect(ok.status).toBe(200);
    expect((await c.session()).body).toMatchObject({ signedIn: true, method: "email-code", subject: "coder" });
    expect((await new Client(run).call("/api/email/code/verify", { runId: run, email: "coder", code: match[1] })).status).toBe(401);
  });

  it("limits stop code guessing; without them the attacker gets in (EMAIL-01)", { timeout: 30_000 }, async () => {
    await account(run, "limited");
    const limited = await new Client(run).call<{ takenOver: boolean; guesses: number }>("/api/email/attack", { runId: run, username: "limited", attack: "guess-code", limited: true });
    expect(limited.body).toMatchObject({ takenOver: false, guesses: 25 });

    await account(run, "unlimited");
    const open = await new Client(run).call<{ takenOver: boolean }>("/api/email/attack", { runId: run, username: "unlimited", attack: "guess-code", limited: false });
    expect(open.body.takenOver).toBe(true);
    const verdict = (await events(run)).find((e) => e.label.startsWith("200: account taken over on code"))!;
    expect(verdict.checks![0]).toMatchObject({ status: "fail", ruleId: "EMAIL-01" });
  });
});

suite("Magic links", () => {
  const run = newRun();

  it("opens a page that changes nothing; the button signs in, once, in the browser that asked", { timeout: 20_000 }, async () => {
    await account(run, "linker");
    const me = new Client(run);
    expect((await me.call("/api/email/link", { runId: run, email: "linker" })).status).toBe(202);
    expect([...me.jar.keys()].some((k) => k.endsWith("authscope-link"))).toBe(true);
    // An unknown address gets the same answer and the same cookie.
    const ghost = new Client(run);
    expect((await ghost.call("/api/email/link", { runId: run, email: "nobody-here" })).status).toBe(202);
    expect([...ghost.jar.keys()].some((k) => k.endsWith("authscope-link"))).toBe(true);
    const { match } = await mail(run, "linker", LINK);
    const page = await me.open(match[0]);
    expect(page.status).toBe(200);
    expect(page.text).toContain("Continue as <strong>linker</strong>");

    // Another browser can't use it, and doesn't spend it.
    const other = await new Client(run).press(match[1]!);
    expect(other.status).toBe(400);
    expect(other.text).toContain("another browser");

    expect((await me.press(match[1]!)).status).toBe(303);
    expect((await me.session()).body).toMatchObject({ signedIn: true, method: "magic-link", subject: "linker" });
    expect((await me.press(match[1]!)).status).toBe(400);
  });

  it("a mail scanner uses up a one-click link (EMAIL-02), but not one that asks first", { timeout: 20_000 }, async () => {
    await account(run, "scanned");
    const me = new Client(run);
    const seen = new Set<string>();
    await me.call("/api/email/link", { runId: run, email: "scanned", oneClick: true, bind: false });
    const first = await mail(run, "scanned", LINK, seen);
    const scan = await new Client(run).call<{ burned: boolean }>("/api/email/attack", { runId: run, username: "scanned", attack: "scanner" });
    expect(scan.body.burned).toBe(true);
    expect((await me.open(first.match[0])).status).toBe(400);

    await me.call("/api/email/link", { runId: run, email: "scanned", oneClick: false, bind: false });
    const second = await mail(run, "scanned", LINK, seen);
    expect((await new Client(run).call<{ burned: boolean }>("/api/email/attack", { runId: run, username: "scanned", attack: "scanner" })).body.burned).toBe(false);
    expect((await me.open(second.match[0])).status).toBe(200);
    expect((await me.press(second.match[1]!)).status).toBe(303);
  });

  it("an unbound link from the attacker signs you in as them (EMAIL-03); a bound one doesn't", { timeout: 30_000 }, async () => {
    const unbound = await new Client(run).call<{ link: string }>("/api/email/attack", { runId: run, attack: "own-link", bind: false });
    const victim = new Client(run);
    const page = await victim.open(unbound.body.link);
    expect(page.text).toContain("Continue as <strong>mallory</strong>");
    expect((await victim.press(new URL(unbound.body.link).searchParams.get("token")!)).status).toBe(303);
    expect((await victim.session()).body).toMatchObject({ signedIn: true, subject: "mallory" });

    const bound = await new Client(run).call<{ link: string }>("/api/email/attack", { runId: run, attack: "own-link", bind: true });
    const victim2 = new Client(run);
    expect((await victim2.press(new URL(bound.body.link).searchParams.get("token")!)).status).toBe(400);
    expect((await victim2.session()).body.signedIn).toBe(false);
  });
});

suite("Password reset", () => {
  const run = newRun();

  it("resets by email, signs out the other sessions, and the link works once", { timeout: 30_000 }, async () => {
    const old = await account(run, "resetter");
    const signedIn = new Client(run);
    expect((await signedIn.call("/api/password/login", { runId: run, username: "resetter", password: old })).status).toBe(200);

    expect((await new Client(run).call("/api/password/reset", { runId: run, email: "resetter" })).status).toBe(202);
    const { match } = await mail(run, "resetter", RESET);
    expect(match[1]).toBe(new URL(LAB!).origin);
    const fresh = strong();
    const done = await new Client(run).call<{ sessionsEnded: number }>("/api/password/reset/complete", { token: match[2], password: fresh });
    expect(done.status).toBe(200);
    expect(done.body.sessionsEnded).toBe(1);
    expect((await signedIn.session()).body.signedIn).toBe(false);

    expect((await new Client(run).call("/api/password/login", { runId: run, username: "resetter", password: old })).status).toBe(401);
    expect((await new Client(run).call("/api/password/login", { runId: run, username: "resetter", password: fresh })).status).toBe(200);
    expect((await new Client(run).call("/api/password/reset/complete", { token: match[2], password: strong() })).status).toBe(410);
  });

  it("without sign-out everywhere, a stolen session survives the reset (RESET-03)", { timeout: 30_000 }, async () => {
    const pw = await account(run, "keeper");
    const attacker = new Client(run);
    await attacker.call("/api/password/login", { runId: run, username: "keeper", password: pw });
    await new Client(run).call("/api/password/reset", { runId: run, email: "keeper", signOutEverywhere: false });
    const { match } = await mail(run, "keeper", RESET);
    expect((await new Client(run).call("/api/password/reset/complete", { token: match[2], password: strong() })).status).toBe(200);
    expect((await attacker.session()).body.signedIn).toBe(true);
    const update = (await events(run)).filter((e) => e.label.startsWith("UPDATE password_accounts")).at(-1)!;
    expect(update.checks!.find((c) => c.id === "sessions")).toMatchObject({ status: "fail", ruleId: "RESET-03" });
  });

  it("a link built from the Host header hands the token to the attacker (RESET-01)", { timeout: 30_000 }, async () => {
    await account(run, "poisoned");
    // The real route, with a forged forwarded host.
    await new Client(run).call("/api/password/reset", { runId: run, email: "poisoned", linkFromHost: true }, "POST", { "X-Forwarded-Host": "evil.test" });
    expect((await mail(run, "poisoned", RESET)).match[1]).toBe("http://evil.test");

    const hit = await new Client(run).call<{ takenOver: boolean }>("/api/email/attack", { runId: run, username: "poisoned", attack: "reset-host", linkFromHost: true });
    expect(hit.body.takenOver).toBe(true);
    await account(run, "safe");
    const miss = await new Client(run).call<{ takenOver: boolean }>("/api/email/attack", { runId: run, username: "safe", attack: "reset-host", linkFromHost: false });
    expect(miss.body.takenOver).toBe(false);
  });

  it("a reusable link works again from an old email (RESET-02)", { timeout: 30_000 }, async () => {
    await account(run, "reuser");
    await new Client(run).call("/api/password/reset", { runId: run, email: "reuser", singleUse: false });
    const { match } = await mail(run, "reuser", RESET);
    expect((await new Client(run).call("/api/password/reset/complete", { token: match[2], password: strong() })).status).toBe(200);
    const replay = await new Client(run).call<{ takenOver: boolean }>("/api/email/attack", { runId: run, username: "reuser", attack: "reset-replay" });
    expect(replay.body.takenOver).toBe(true);
  });

  it("the reset form names real accounts only when it's leaky", { timeout: 60_000 }, async () => {
    const leaky = await new Client(newRun()).call<{ found: string[] }>("/api/email/attack", { runId: run, attack: "reset-enumerate", leaky: true });
    expect(leaky.body.found).toEqual(expect.arrayContaining(["frank", "grace", "heidi", "ivan", "judy"]));
    const uniformRun = newRun();
    const uniform = await new Client(uniformRun).call<{ found: string[] }>("/api/email/attack", { runId: uniformRun, attack: "reset-enumerate", leaky: false });
    expect(uniform.body.found).toEqual([]);
  });
});
