// End-to-end: the illustrated phishing relay. A script that draws events and
// sends nothing, so it runs anywhere, the cluster included.
//   LAB_URL=http://localhost:3000 pnpm --filter @authscope/lab test

import { describe, expect, it } from "vitest";

const LAB = process.env.LAB_URL;
const suite = LAB ? describe : describe.skip;
const newRun = () => `relay-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

async function play(runId: string, factor: string) {
  const r = await fetch(`${LAB}/api/illustrate/relay`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: LAB! },
    body: JSON.stringify({ runId, factor }),
  });
  return { status: r.status, body: (await r.json()) as { takenOver?: boolean; error?: string } };
}

async function events(run: string): Promise<{ label: string; status?: string; payload?: Record<string, unknown>; checks?: { id: string; status: string }[] }[]> {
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

suite("Phishing relay, illustrated", () => {
  it("a relayed authenticator code gets the attacker a session", { timeout: 15_000 }, async () => {
    const run = newRun();
    expect((await play(run, "totp")).body.takenOver).toBe(true);
    const ev = await events(run);
    expect(ev.every((e) => String(e.payload?.illustration).startsWith("Illustration"))).toBe(true);
    const win = ev.find((e) => e.label.startsWith("Signed in: Set-Cookie: session, delivered to the attacker"))!;
    expect(win.checks!.find((c) => c.id === "phishing")!.status).toBe("fail");
  });

  it("a texted code goes the same way", { timeout: 15_000 }, async () => {
    const run = newRun();
    expect((await play(run, "sms")).body.takenOver).toBe(true);
    expect((await events(run)).some((e) => e.label.startsWith("The user reads 215 607 on their phone"))).toBe(true);
  });

  it("an emailed code goes the same way", { timeout: 15_000 }, async () => {
    const run = newRun();
    expect((await play(run, "email-code")).body.takenOver).toBe(true);
    expect((await events(run)).some((e) => e.label.startsWith("The user reads"))).toBe(true);
  });

  it("a passkey leaves the relay nothing to forward", { timeout: 15_000 }, async () => {
    const run = newRun();
    expect((await play(run, "passkey")).body.takenOver).toBe(false);
    const last = (await events(run)).at(-1)!;
    expect(last).toMatchObject({ label: "No session: the relay fails", status: "pass" });
  });

  it("refuses an unknown factor", async () => {
    expect((await play(newRun(), "carrier-pigeon")).status).toBe(400);
  });
});
