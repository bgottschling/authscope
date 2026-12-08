// End-to-end: the passwords lab over HTTP, with throwaway test passwords.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test
// Skipped when LAB_URL isn't set, or with LAB_PASSWORD=0.

import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB && process.env.LAB_PASSWORD !== "0" ? describe : describe.skip;
const newRun = () => `pw-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
const runId = newRun();

/** A long random passphrase: passes the policy and isn't on any list. */
const strong = () => `e2e ${crypto.randomUUID()} passphrase`;

class Client {
  cookie = "";
  readonly run: string;

  constructor(run = runId) {
    this.run = run;
  }

  async call<T = Record<string, unknown>>(path: string, body?: unknown, method = "POST") {
    const r = await fetch(`${LAB}${path}`, {
      method,
      headers: { "Content-Type": "application/json", Origin: LAB!, ...(this.cookie ? { Cookie: this.cookie } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const set = r.headers.get("set-cookie");
    if (set) this.cookie = set.split(";")[0]!;
    return { status: r.status, headers: r.headers, body: (await r.json().catch(() => ({}))) as T & { error?: string } };
  }

  register(username: string, password: string, settings: { storage?: string; enforcePolicy?: boolean; throttled?: boolean } = {}) {
    return this.call<{ username: string }>("/api/password/register", { runId: this.run, username, password, ...settings });
  }

  login(username: string, password: string) {
    return this.call<{ user: string }>("/api/password/login", { runId: this.run, username, password });
  }

  attack(username: string, attack: "leak" | "guess") {
    return this.call<{ cracked?: boolean; takenOver?: boolean; throttled?: boolean; guesses: number; password?: string }>("/api/password/attack", { runId: this.run, username, attack });
  }

  directoryAttack(attack: "stuff" | "spray" | "enumerate", leaky = false) {
    return this.call<{ takenOver?: string[]; found?: string[] }>("/api/password/attack", { runId: this.run, attack, leaky });
  }
}

async function events(run = runId): Promise<{ label: string; status?: string; payload?: Record<string, unknown>; checks?: { id: string; status: string; ruleId?: string }[] }[]> {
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

suite("Passwords: create an account and sign in", () => {
  it("refuses a short, common password while the policy is on", async () => {
    const r = await new Client().register("weak-policy", "password123");
    expect(r.status).toBe(422);
    expect(r.body.error).toMatch(/refused/);
  });

  it("stores Argon2id, signs in, and answers a wrong password like an unknown user", async () => {
    const c = new Client();
    const password = strong();
    expect((await c.register("argon-user", password)).status).toBe(201);

    const insert = (await events()).filter((e) => e.label === "INSERT INTO password_accounts").at(-1)!;
    expect(insert.status).toBe("pass");
    expect(String(insert.payload!.stored)).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);

    const ok = await c.login("ARGON-USER", password);
    expect(ok.status).toBe(200);
    expect(ok.body.user).toBe("argon-user");
    const session = await c.call<{ signedIn: boolean; method: string }>("/api/session", undefined, "GET");
    expect(session.body).toMatchObject({ signedIn: true, method: "password" });

    const wrong = await new Client().login("argon-user", "not the password at all");
    const unknown = await new Client().login("nobody-here", "not the password at all");
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body.error).toBe(unknown.body.error);
  });

  it("says a taken username is taken, and flags that as enumeration (PW-05)", async () => {
    const c = new Client();
    expect((await c.register("taken-name", strong())).status).toBe(201);
    expect((await c.register("taken-name", strong())).status).toBe(409);
    const taken = (await events()).find((e) => e.label === "409: that username is taken")!;
    expect(taken.checks![0]).toMatchObject({ status: "warn", ruleId: "PW-05" });
  });
});

suite("Passwords: a leaked table", () => {
  it("plain text: nothing to crack (PW-01)", async () => {
    const c = new Client();
    await c.register("plain-user", strong(), { storage: "plain" });
    const r = await c.attack("plain-user", "leak");
    expect(r.body).toMatchObject({ cracked: true, guesses: 0 });
  });

  it("unsalted SHA-256: a common password falls to the wordlist at once (PW-02)", async () => {
    const c = new Client();
    await c.register("sha-user", "Password123", { storage: "sha256", enforcePolicy: false });
    const r = await c.attack("sha-user", "leak");
    expect(r.body).toMatchObject({ cracked: true, password: "Password123" });
  });

  it("Argon2id with a strong password: the wordlist fails, slowly", { timeout: 30_000 }, async () => {
    const c = new Client();
    await c.register("strong-user", strong());
    const r = await c.attack("strong-user", "leak");
    expect(r.body.cracked).toBe(false);
    expect(r.body.guesses).toBeGreaterThan(10);
  });
});

suite("Passwords: guessing online", () => {
  it("throttling stops the script after the free tries, and the real user waits too", { timeout: 20_000 }, async () => {
    const c = new Client();
    const password = strong();
    await c.register("throttled-user", password);
    const r = await c.attack("throttled-user", "guess");
    expect(r.body).toMatchObject({ takenOver: false, throttled: true, guesses: 5 });

    const blocked = await c.login("throttled-user", password);
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("with no throttling and a common password, the account falls (PW-04)", { timeout: 20_000 }, async () => {
    const c = new Client();
    await c.register("open-user", "letmein", { enforcePolicy: false, throttled: false });
    const r = await c.attack("open-user", "guess");
    expect(r.body.takenOver).toBe(true);
    const verdict = (await events()).find((e) => e.label.startsWith("200: account taken over"))!;
    expect(verdict.checks!.find((k) => k.id === "throttle")).toMatchObject({ status: "fail", ruleId: "PW-04" });
  });
});

suite("Passwords: breaches and the whole directory", () => {
  const run = newRun();

  it("refuses a password from a known breach at sign-up (PW-06)", async () => {
    const r = await new Client(run).register("breach-check", "frankie goes to the lake 1987");
    expect(r.status).toBe(422);
    expect(r.body.error).toMatch(/PW-06/);
    const check = (await events(run)).find((e) => e.label.startsWith("Checks known breaches"))!;
    expect(check.checks![0]).toMatchObject({ status: "fail", ruleId: "PW-06" });
    expect(String(check.payload!.sent)).toMatch(/GET \/range\/[0-9A-F]{5} from its own leak list/);
  });

  it("credential stuffing takes over whoever reused a leaked password", { timeout: 30_000 }, async () => {
    const c = new Client(run);
    expect((await c.register("alice", "sunrise over the harbor 2019", { enforcePolicy: false })).status).toBe(201);
    const r = await c.directoryAttack("stuff");
    expect(r.body.takenOver).toEqual(expect.arrayContaining(["alice", "frank", "grace"]));
    expect(r.body.takenOver).not.toContain("judy");
  });

  it("spraying stays under per-account throttling and finds the seasonal passwords (PW-07)", { timeout: 30_000 }, async () => {
    const r = await new Client(run).directoryAttack("spray");
    expect(r.body.takenOver).toEqual(expect.arrayContaining(["heidi", "ivan"]));
    const verdict = (await events(run)).find((e) => e.label.endsWith("accounts fell: heidi, ivan") || e.label.includes("accounts fell"))!;
    expect(verdict.checks!.find((k) => k.id === "throttle")).toMatchObject({ status: "fail", ruleId: "PW-07" });
    expect(verdict.checks!.find((k) => k.id === "spray-detected")?.status).toBe("pass");
  });

  it("leaky messages give the usernames away; one answer for both doesn't", { timeout: 30_000 }, async () => {
    const leaky = await new Client(newRun()).directoryAttack("enumerate", true);
    expect(leaky.body.found).toEqual(expect.arrayContaining(["frank", "grace", "heidi", "ivan", "judy"]));

    const uniformRun = newRun();
    await new Client(uniformRun).directoryAttack("enumerate", false);
    const verdict = (await events(uniformRun)).find((e) => e.label.startsWith("The attacker learns") || e.label === "The answers give nothing away")!;
    expect(verdict.checks!.find((k) => k.id === "same-answer")?.status).toBe("pass");
    expect(Object.values(verdict.payload!.answers as Record<string, string>).every((a) => a.startsWith("401 Wrong username or password"))).toBe(true);
  });
});
