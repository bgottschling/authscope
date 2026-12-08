// End-to-end: texted codes over the simulated phone network, on throwaway accounts.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test
// Skipped when LAB_URL isn't set, or with LAB_PASSWORD=0 (it signs in with passwords).

import { base32Decode, hotp, secondsLeft, timeStep } from "@authscope/engine/otp";
import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB && process.env.LAB_PASSWORD !== "0" ? describe : describe.skip;
const newRun = () => `sms-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
const strong = () => `e2e ${crypto.randomUUID()} passphrase`;

type Settings = { simCheck?: boolean; limited?: boolean };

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
    return { status: r.status, body: (await r.json().catch(() => ({}))) as T & { error?: string } };
  }

  login(username: string, password: string) {
    return this.call<{ user?: string; mfaRequired?: boolean; factors?: string[] }>("/api/password/login", { runId: this.run, username, password });
  }
  attack(username: string, attack: "sim-swap" | "flood", s: Settings) {
    return this.call<{ takenOver?: boolean; blocked?: boolean; sent?: number; stopped?: boolean }>("/api/sms/attack", { runId: this.run, username, attack, ...s });
  }
  session() {
    return this.call<{ signedIn: boolean; method?: string; subject?: string }>("/api/session", undefined, "GET");
  }
}

interface Phone {
  phone: string | null;
  service: string;
  messages: { id: string; body: string }[];
}

async function phone(run: string, username: string): Promise<Phone> {
  return (await (await fetch(`${LAB}/api/sms/phone?run=${run}&username=${username}`)).json()) as Phone;
}

/** The newest code on the owner's phone. */
async function newestCode(run: string, username: string): Promise<string> {
  const p = await phone(run, username);
  return p.messages[0]!.body.match(/#(\d{6})$/)![1]!;
}

async function events(run: string): Promise<{ label: string; checks?: { id: string; status: string; ruleId?: string }[] }[]> {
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

/** A password account with a confirmed phone; the client stays signed in with the password. */
async function withPhone(run: string, username: string, s: Settings = {}) {
  const c = new Client(run);
  const password = strong();
  expect((await c.call("/api/password/register", { runId: run, username, password })).status).toBe(201);
  expect((await c.login(username, password)).status).toBe(200);
  const added = await c.call<{ phone: string }>("/api/sms/enroll", { runId: run, ...s });
  expect(added.status).toBe(200);
  expect(added.body.phone).toMatch(/^\+1 202-555-01\d\d$/);
  expect((await c.call("/api/sms/confirm", { runId: run, code: await newestCode(run, username) })).status).toBe(200);
  return { c, password, number: added.body.phone };
}

suite("SMS: add a phone and sign in", () => {
  const run = newRun();

  it("needs a signed-in password session to add a phone", async () => {
    expect((await new Client(run).call("/api/sms/enroll", { runId: run })).status).toBe(401);
  });

  it("texts a code to the simulated phone, and signs in with it after the password", { timeout: 20_000 }, async () => {
    const { password, number } = await withPhone(run, "texter");
    const p = await phone(run, "texter");
    expect(p).toMatchObject({ phone: number, service: "ok" });
    expect(p.messages[0]!.body).toMatch(/\n\n@[^\s]+ #\d{6}$/);

    const c = new Client(run);
    expect((await c.login("texter", password)).body).toMatchObject({ mfaRequired: true, factors: ["sms"] });
    expect((await c.call("/api/sms/send", { runId: run })).status).toBe(202);
    const code = await newestCode(run, "texter");
    expect((await c.call("/api/sms/verify", { runId: run, code: code === "000000" ? "000001" : "000000" })).status).toBe(401);
    expect((await c.call("/api/sms/verify", { runId: run, code })).status).toBe(200);
    expect((await c.session()).body).toMatchObject({ signedIn: true, method: "password+sms", subject: "texter" });
  });
});

suite("SMS: attacks", () => {
  const run = newRun();

  it("a SIM swap is stopped by asking the carrier first, and gets in when the app doesn't ask (SMS-01)", { timeout: 20_000 }, async () => {
    await withPhone(run, "swapped", { limited: false });
    const blocked = await new Client(run).attack("swapped", "sim-swap", { simCheck: true, limited: false });
    expect(blocked.body).toMatchObject({ takenOver: false, blocked: true });
    expect((await phone(run, "swapped")).service).toBe("lost");

    const hit = await new Client(run).attack("swapped", "sim-swap", { simCheck: false, limited: false });
    expect(hit.body.takenOver).toBe(true);
    const verdict = (await events(run)).find((e) => e.label === "Signed in as swapped: the texted code worked")!;
    expect(verdict.checks!.find((k) => k.id === "sim-swap")).toMatchObject({ status: "fail", ruleId: "SMS-01" });

    expect((await new Client(run).call("/api/sms/restore", { runId: run, username: "swapped" })).status).toBe(200);
    expect((await phone(run, "swapped")).service).toBe("ok");
  });

  it("an authenticator app doesn't help when the code step also offers a text (SMS-02)", { timeout: 30_000 }, async () => {
    const { c } = await withPhone(run, "both", { limited: false });
    const e = await c.call<{ secret: string }>("/api/totp/enroll", { runId: run });
    if (secondsLeft(Date.now() / 1000) < 5) await new Promise((r) => setTimeout(r, 5500));
    const code = (await hotp(base32Decode(e.body.secret), timeStep(Date.now() / 1000))).code;
    expect((await c.call("/api/totp/confirm", { runId: run, code })).status).toBe(200);

    const r = await new Client(run).attack("both", "sim-swap", { simCheck: false, limited: false });
    expect(r.body.takenOver).toBe(true);
    const skip = (await events(run)).find((ev) => ev.label.startsWith("Skips the authenticator app"))!;
    expect(skip.checks![0]).toMatchObject({ status: "fail", ruleId: "SMS-02" });
  });

  it("the send limit stops texts in a loop; without it, all go out (SMS-03)", { timeout: 20_000 }, async () => {
    await withPhone(run, "flooded");
    const limited = await new Client(run).attack("flooded", "flood", { limited: true });
    expect(limited.body.stopped).toBe(true);
    expect(limited.body.sent).toBeLessThan(3);

    await withPhone(run, "open-flood", { limited: false });
    const open = await new Client(run).attack("open-flood", "flood", { limited: false });
    expect(open.body).toMatchObject({ stopped: false, sent: 10 });
    expect((await phone(run, "open-flood")).messages.length).toBeGreaterThanOrEqual(8);
  });
});
