// Unit tests for the stage's run model: no server needed.

import { describe, expect, it } from "vitest";
import type { FlowEvent } from "../src/shared/events";
import { decidingIndex, diffChecks, ending, matchStep, resolve, uniqueSteps, type Take } from "../src/components/lab/takes";

let n = 0;
const ev = (e: Partial<FlowEvent> & Pick<FlowEvent, "from" | "to" | "label">): FlowEvent => ({ id: `e${n++}`, runId: "r", at: n, kind: "request", ...e });
const check = (id: string, status: "pass" | "fail" | "warn", ruleId?: string) => ({ id, label: id, status, ruleId });

const normal = [
  ev({ from: "browser", to: "app", label: "GET /api/saml/start" }),
  ev({ from: "labidp", to: "browser", label: "Signs an assertion for alice; the page posts it to the SP", kind: "response" }),
  ev({ from: "browser", to: "app", label: "POST /api/saml/acs (SAMLResponse)" }),
  ev({ from: "app", to: "app", label: "Checks the response: accepted", kind: "note", checks: [check("signed", "pass"), check("wrapping", "pass")] }),
  ev({ from: "app", to: "browser", label: "Signed in as alice by SAML (Set-Cookie: session)", kind: "response", status: "pass" }),
];
const attack = [
  ev({ from: "labidp", to: "attacker", label: "Signs in at the IdP as mallory", kind: "attack" }),
  ev({ from: "attacker", to: "attacker", label: "Copies the assertion, makes the copy say admin", kind: "attack" }),
  ev({ from: "attacker", to: "app", label: "POST /api/saml/acs (SAMLResponse, as the attacker sends it)", kind: "attack" }),
  ev({ from: "app", to: "app", label: "Checks the response: accepted", kind: "note", checks: [check("signed", "pass"), check("wrapping", "fail", "SAML-02")] }),
  ev({ from: "app", to: "attacker", label: "Signed in as admin, in the attacker's browser", kind: "response", status: "fail" }),
];

const take = (events: FlowEvent[], extra: Partial<Take> = {}) =>
  resolve({ id: "t", module: "saml", eventIds: events.map((e) => e.id), startedAt: 0, ...extra }, new Map(events.map((e) => [e.id, e])));

describe("runs", () => {
  it("reads an attack from its events when the action didn't say", () => {
    expect(take(normal).mode).toBe("normal");
    expect(take(attack).mode).toBe("attack");
    expect(take(normal, { mode: "attack" }).mode).toBe("attack");
  });

  it("finds the step where the app decides, or falls back to the last step", () => {
    expect(decidingIndex(attack)).toBe(3);
    expect(decidingIndex(attack.slice(0, 3))).toBe(2);
  });

  it("ends an attack by the module's verdict when there is one, else by the last step", () => {
    expect(ending(take(attack))).toMatchObject({ kind: "landed" });
    expect(ending(take(attack, { verdict: { landed: false, headline: "Refused" } }))).toEqual({ kind: "stopped", headline: "Refused" });
    expect(ending(take(normal))).toMatchObject({ kind: "done" });
  });

  it("pairs the same step across runs, and the last steps with each other", () => {
    expect(matchStep(attack, 2, normal)).toBe(2);
    expect(matchStep(attack, 3, normal)).toBe(3);
    expect(matchStep(attack, 4, normal)).toBe(4);
    expect(matchStep(attack, 1, normal)).toBe(-1);
  });

  it("marks the one check that came out differently", () => {
    const rows = diffChecks(normal[3], attack[3]);
    expect(rows.filter((r) => r.differs)).toEqual([{ id: "wrapping", label: "wrapping", a: "pass", b: "fail", ruleId: "SAML-02", differs: true }]);
  });

  it("marks the steps one run has and the other doesn't", () => {
    expect([...uniqueSteps(attack, normal)]).toEqual([0, 1]);
    expect([...uniqueSteps(normal, attack)]).toEqual([0, 1]);
  });
});
