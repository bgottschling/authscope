// End-to-end: the authenticator-app lab over HTTP, on throwaway accounts.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test
// Skipped when LAB_URL isn't set, or with LAB_PASSWORD=0 (it signs in with passwords).

import { base32Decode, hotp, secondsLeft, timeStep } from "@authscope/engine/otp";
import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB && process.env.LAB_PASSWORD !== "0" ? describe : describe.skip;
const newRun = () => `totp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
const strong = () => `e2e ${crypto.randomUUID()} passphrase`;

type Settings = { encrypted?: boolean; window?: number; throttle?: "account" | "attempt" | "off"; replayProtection?: boolean };

/** A browser: keeps every cookie the lab sets, by name. */
class Client {
  jar = new Map<string, string>();
  readonly run: string;
  constructor(run: string) {
    this.run = run;
  }

  async call<T = Record<string, unknown>>(path: string, body?: unknown, method = "POST") {
    const cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
    const r = await fetch(`${LAB}${path}`, {
      method,
      headers: { "Content-Type": "application/json", Origin: LAB!, ...(cookie ? { Cookie: cookie } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    for (const c of r.headers.getSetCookie()) {
      const [pair] = c.split(";");
      const [k, ...v] = pair!.split("=");
      if (/max-age=0/i.test(c) || v.join("=") === "") this.jar.delete(k!);
      else this.jar.set(k!, v.join("="));
    }
    return { status: r.status, headers: r.headers, body: (await r.json().catch(() => ({}))) as T & { error?: string } };
  }

  register(username: string, password: string, settings: { enforcePolicy?: boolean } = {}) {
    return this.call("/api/password/register", { runId: this.run, username, password, ...settings });
  }
  login(username: string, password: string) {
    return this.call<{ user?: string; mfaRequired?: boolean }>("/api/password/login", { runId: this.run, username, password });
  }
  enroll(settings: Settings = {}) {
    return this.call<{ uri: string; secret: string }>("/api/totp/enroll", { runId: this.run, ...settings });
  }
  confirm(code: string) {
    return this.call<{ recoveryCodes: string[] }>("/api/totp/confirm", { runId: this.run, code });
  }
  verify(code: string) {
    return this.call<{ user: string; recoveryCodesLeft?: number }>("/api/totp/verify", { runId: this.run, code });
  }
  attack(username: string, attack: "guess" | "replay" | "leak") {
    return this.call<{ takenOver?: boolean; throttled?: boolean; guesses?: number; simulated?: boolean; exposed?: boolean; code?: string }>("/api/totp/attack", { runId: this.run, username, attack });
  }
  session() {
    return this.call<{ signedIn: boolean; method?: string; subject?: string }>("/api/session", undefined, "GET");
  }
}

async function events(run: string): Promise<{ label: string; status?: string; payload?: Record<string, unknown>; checks?: { id: string; status: string; ruleId?: string }[] }[]> {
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

/** Waits until at least 5 s remain in the current 30 s step, so a code computed now stays current. */
async function steadyClock() {
  const left = secondsLeft(Date.now() / 1000);
  if (left < 5) await new Promise((r) => setTimeout(r, (left + 0.2) * 1000));
}

/** The code a phone shows, `drift` steps from now. */
async function codeAt(secret: string, drift = 0): Promise<string> {
  return (await hotp(base32Decode(secret), timeStep(Date.now() / 1000) + drift)).code;
}

/** A password account with a confirmed authenticator: confirmed with the previous step's code, so the current one is still unused. */
async function enrolled(run: string, username: string, settings: Settings = {}, password = strong()) {
  const c = new Client(run);
  expect((await c.register(username, password, { enforcePolicy: password.startsWith("e2e ") })).status).toBe(201);
  expect((await c.login(username, password)).status).toBe(200);
  const e = await c.enroll({ window: 1, ...settings });
  expect(e.status).toBe(200);
  await steadyClock();
  const confirmed = await c.confirm(await codeAt(e.body.secret, -1));
  expect(confirmed.status).toBe(200);
  return { password, secret: e.body.secret, recovery: confirmed.body.recoveryCodes };
}

suite("TOTP: set-up and sign-in", () => {
  const run = newRun();
  let account: Awaited<ReturnType<typeof enrolled>>;

  it("needs a signed-in password session to set up", async () => {
    const r = await new Client(run).enroll();
    expect(r.status).toBe(401);
  });

  it("stores an encrypted 160-bit secret and turns on after a code is typed back", async () => {
    account = await enrolled(run, "totp-user");
    expect(account.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(account.recovery).toHaveLength(10);
    const insert = (await events(run)).find((e) => e.label.startsWith("INSERT INTO totp_factors"))!;
    expect(String(insert.payload!.stored)).toMatch(/^v1\./);
    expect(insert.checks![0]).toMatchObject({ id: "secret-storage", status: "pass" });
  });

  it("asks for a code after the password, with no session until then", async () => {
    const c = new Client(run);
    const first = await c.login("totp-user", account.password);
    expect(first.body).toMatchObject({ mfaRequired: true, user: "totp-user" });
    expect([...c.jar.keys()].some((k) => k.endsWith("authscope-mfa"))).toBe(true);
    expect((await c.session()).body.signedIn).toBe(false);

    await steadyClock();
    const code = await codeAt(account.secret);
    const ok = await c.verify(code);
    expect(ok.status).toBe(200);
    expect((await c.session()).body).toMatchObject({ signedIn: true, method: "password+totp", subject: "totp-user" });

    // The same code again, from another sign-in: refused.
    const again = new Client(run);
    await again.login("totp-user", account.password);
    const replay = await again.verify(code);
    expect(replay.status).toBe(401);
    expect(replay.body.error).toMatch(/already used/);

    const attacker = await new Client(run).attack("totp-user", "replay");
    expect(attacker.body.takenOver).toBe(false);
  });

  it("takes a recovery code once", async () => {
    const c = new Client(run);
    await c.login("totp-user", account.password);
    const used = await c.verify(account.recovery[0]!);
    expect(used.status).toBe(200);
    expect(used.body.recoveryCodesLeft).toBe(9);

    const again = new Client(run);
    await again.login("totp-user", account.password);
    expect((await again.verify(account.recovery[0]!)).status).toBe(401);
  });

  it("refuses a wrong code without a session", async () => {
    const c = new Client(run);
    await c.login("totp-user", account.password);
    const wrong = await c.verify((Number(await codeAt(account.secret)) + 1).toString().padStart(6, "0").slice(-6));
    expect(wrong.status).toBe(401);
    expect((await c.session()).body.signedIn).toBe(false);
  });
});

suite("TOTP: attacks", () => {
  const run = newRun();

  it("per-account throttling stops code guessing, and the real user waits too", { timeout: 30_000 }, async () => {
    const a = await enrolled(run, "throttled", { throttle: "account" });
    const r = await new Client(run).attack("throttled", "guess");
    expect(r.body).toMatchObject({ takenOver: false, throttled: true, guesses: 5 });
    const c = new Client(run);
    await c.login("throttled", a.password);
    const blocked = await c.verify(await codeAt(a.secret));
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("a limit per sign-in attempt resets with each new sign-in, and the guessing gets in (TOTP-03)", { timeout: 60_000 }, async () => {
    await enrolled(run, "authquake", { throttle: "attempt" });
    const r = await new Client(run).attack("authquake", "guess");
    expect(r.body).toMatchObject({ takenOver: true, simulated: true });
    const verdict = (await events(run)).find((e) => e.label.startsWith("200: account taken over after"))!;
    expect(verdict.checks!.find((k) => k.id === "code-throttle")).toMatchObject({ status: "fail", ruleId: "TOTP-03" });
  });

  it("without replay protection, a code someone saw works again (TOTP-02)", { timeout: 20_000 }, async () => {
    const a = await enrolled(run, "no-replay-check", { replayProtection: false });
    const c = new Client(run);
    await c.login("no-replay-check", a.password);
    await steadyClock();
    expect((await c.verify(await codeAt(a.secret))).status).toBe(200);
    const r = await new Client(run).attack("no-replay-check", "replay");
    expect(r.body.takenOver).toBe(true);
  });

  it("a leaked plain-text secret makes the current code (TOTP-01); an encrypted one doesn't", { timeout: 20_000 }, async () => {
    const plain = await enrolled(run, "plain-secret", { encrypted: false });
    await steadyClock();
    const leaked = await new Client(run).attack("plain-secret", "leak");
    expect(leaked.body).toMatchObject({ exposed: true, code: await codeAt(plain.secret) });

    const sealed = await new Client(run).attack("throttled", "leak");
    expect(sealed.body.exposed).toBe(false);
  });

  it("credential stuffing finds the password but stops at the code step", { timeout: 40_000 }, async () => {
    const stuffRun = newRun();
    await enrolled(stuffRun, "alice", {}, "sunrise over the harbor 2019");
    const r = await new Client(stuffRun).call<{ takenOver: string[]; stopped: string[] }>("/api/password/attack", { runId: stuffRun, attack: "stuff" });
    expect(r.body.stopped).toContain("alice");
    expect(r.body.takenOver).not.toContain("alice");
    expect(r.body.takenOver).toEqual(expect.arrayContaining(["frank", "grace"]));
  });
});
