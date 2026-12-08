// Illustrations: scripted walk-throughs drawn on the diagram, for attacks the
// lab shows rather than runs. Nothing here sends a request, builds a page or
// touches an account: every value is made up, and every step says so.
//
// The phishing relay: a look-alike page passes what the user types to the
// real site in real time, one-time code included, and keeps the session.
// A passkey leaves it nothing to pass on.

import type { Check } from "@authscope/engine";
import type { Actor, FlowEvent } from "@/shared/events";
import { config } from "./config";
import { emit } from "./events";
import { step } from "./telemetry";

export type RelayFactor = "totp" | "sms" | "email-code" | "passkey";
export const RELAY_FACTORS: readonly RelayFactor[] = ["totp", "sms", "email-code", "passkey"];

/** A reserved example domain: it can't belong to anyone. */
const LOOK_ALIKE = "authscope-login.example";
const NOTE = "Illustration: nothing was sent, and no look-alike page exists. The values are made up.";
const PACE_MS = 180;

const pause = () => new Promise((r) => setTimeout(r, PACE_MS));

/** Which sign-in methods a relay defeats, and why. */
export const PHISHING_RESISTANCE: Record<string, string> = {
  password: "relayed: the password works from anywhere",
  "authenticator code (TOTP)": "relayed: the code isn't tied to a site, and lives 30 seconds or more",
  "SMS or emailed code": "relayed: same as an authenticator code, with minutes to spare",
  "push approval": "relayed: the user approves the attacker's sign-in (number matching helps, a little)",
  "magic link, bound to the browser that asked": "resists: the link works only beside a cookie the look-alike page never sees",
  "magic link, unbound": "relayed if the user pastes the link into the look-alike page",
  passkey: "resists: the browser won't use a passkey for another site, and signs the page's own origin into every answer",
};

function stepper(runId: string) {
  let n = 0;
  return async (from: Actor, to: Actor, label: string, extra: Partial<Pick<FlowEvent, "kind" | "status" | "payload" | "checks">> = {}) => {
    if (n++ > 0) await pause();
    emit({
      runId,
      from,
      to,
      kind: extra.kind ?? (from === "attacker" ? "attack" : "request"),
      label,
      status: extra.status,
      checks: extra.checks,
      payload: { ...extra.payload, illustration: NOTE },
    });
  };
}

const PHISHABLE = (what: string, window: string): Check => ({
  id: "phishing",
  label: "Phishing-resistant",
  status: "fail",
  detail: `no: ${what} isn't tied to the site it was typed into, so the relay passes it on within its ${window}`,
});

/** Plays the relay for one way of signing in. */
export function illustrateRelay(runId: string, factor: RelayFactor) {
  return step("illustrate.relay", { "authscope.run": runId, "authscope.illustration": factor }, async () => {
    const say = stepper(runId);
    const real = new URL(config.publicUrl).host;

    await say("attacker", "browser", `A message leads to ${LOOK_ALIKE}, a copy of the sign-in page`, {
      status: "warn",
      payload: { realSite: real, lookAlike: LOOK_ALIKE, tell: "the address bar is the only difference the user can see" },
    });

    if (factor === "passkey") {
      await say("browser", "attacker", "The user types a username into the look-alike page");
      await say("attacker", "app", "The relay asks the real site for a sign-in challenge", { payload: { asIf: "it were the user's browser" } });
      await say("app", "attacker", "200: a challenge, for passkeys of this site", { kind: "response", payload: { rpId: config.rpId } });
      await say("attacker", "browser", "The look-alike page asks the browser for a passkey, with that challenge");
      await say("browser", "authenticator", `The browser checks which site is asking: ${LOOK_ALIKE}`, {
        status: "pass",
        checks: [
          {
            id: "rp-id",
            label: "The page may use this site's passkeys",
            status: "pass",
            detail: `refused: a page on ${LOOK_ALIKE} can ask only for passkeys of ${LOOK_ALIKE}, and the user has none there`,
          },
        ],
        payload: { requestedRpId: config.rpId, pageSite: LOOK_ALIKE },
      });
      await say("authenticator", "browser", "No passkey for this site: nothing is signed", { kind: "response", status: "pass" });
      await say("attacker", "app", "The relay has nothing to forward", {
        status: "pass",
        checks: [
          {
            id: "origin",
            label: "Origin matches",
            status: "pass",
            detail: `and even a signature made somehow would carry origin https://${LOOK_ALIKE}, which the real site refuses. The passkey sign-in's phishing toggle runs that check for real.`,
          },
        ],
      });
      await say("app", "attacker", "No session: the relay fails", {
        kind: "response",
        status: "pass",
        payload: { resistance: PHISHING_RESISTANCE },
      });
      return { factor, takenOver: false, steps: 9 };
    }

    const viaEmail = factor === "email-code";
    const viaText = factor === "sms";
    const code = viaEmail ? "730 418" : viaText ? "215 607" : "482 913";
    const kind = viaEmail ? "an emailed code" : viaText ? "a texted code" : "an authenticator code";
    const lifetime = viaEmail ? "10 minutes" : viaText ? "5 minutes" : "30 seconds";
    await say("browser", "attacker", "The user types username and password into the look-alike page", {
      status: "warn",
      payload: { password: "•••••••• (the attacker now has it)" },
    });
    await say("attacker", "app", "The relay sends them to the real site from its own server", {
      payload: { asIf: "it were the user's browser: same fields, same order" },
    });
    await say("app", "attacker", viaEmail ? "200: password right; a code is on its way by email" : viaText ? "200: password right; a code is on its way by text" : "200: password right; now a code from the authenticator app", {
      kind: "response",
      payload: { realSiteSees: "a right password, from an ordinary-looking client" },
    });
    await say("attacker", "browser", "The look-alike page asks for the code too");
    if (viaEmail) {
      await say("app", "mail", "The real site emails the code to the real user", { payload: { code } });
      await say("mail", "browser", `The user reads ${code} in their inbox`, { kind: "response" });
    } else if (viaText) {
      await say("app", "carrier", "The real site texts the code to the real user's phone", { payload: { code, lastLine: "an origin-bound @site #code line helps autofill, not a person typing" } });
      await say("carrier", "browser", `The user reads ${code} on their phone`, { kind: "response" });
    } else {
      await say("authenticator", "browser", `The phone shows ${code}`, { kind: "response" });
    }
    await say("browser", "attacker", `The user types ${code} into the look-alike page`, { status: "warn" });
    await say("attacker", "app", `The relay sends ${code} at once, well inside its ${lifetime}`);
    await say("app", "attacker", "Signed in: Set-Cookie: session, delivered to the attacker", {
      kind: "response",
      status: "fail",
      checks: [
        PHISHABLE(kind, lifetime),
        {
          id: "replay",
          label: "A code works only once",
          status: "info",
          detail: "no help here: the relay's use is the first one, and the user's never arrives",
        },
      ],
    });
    await say("attacker", "browser", "The look-alike page shows an error, or forwards to the real site", {
      status: "fail",
      payload: { attackerKeeps: "the session cookie, until it expires or is revoked", userSees: "a hiccup, at most" },
    });
    await say("attacker", "attacker", "What would have stopped it", {
      kind: "note",
      status: "info",
      payload: {
        stops: "a passkey: play this illustration again with the passkey",
        helps: "short sessions bound to the device, alerts on sign-ins from new places, and asking for a passkey again before sensitive actions",
        resistance: PHISHING_RESISTANCE,
      },
    });
    return { factor, takenOver: true, steps: viaEmail || viaText ? 12 : 11 };
  });
}
