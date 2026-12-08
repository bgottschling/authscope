// Checks for codes sent by text message. The phone network can't prove who
// holds a number: a carrier can be talked into moving it to a new SIM, and
// codes follow the number. NIST SP 800-63B-4 lists the phone network (SMS and
// voice) as a restricted authenticator for these reasons.

import type { Check } from "../types.ts";

/** How recent a SIM change has to be to stop a text, as banks and carriers' SIM-swap checks use. */
export const SIM_CHANGE_DAYS = 7;

/** Texts per number allowed in a window, when the limit is on. */
export const TEXT_LIMIT = { texts: 3, minutes: 10 } as const;

/** A rough price for one text through a messaging gateway, in US dollars. International routes cost more. */
export const COST_PER_TEXT_USD = 0.05;

/**
 * The text a careful site sends: the code, a warning, and a last line in the
 * origin-bound format ("@host #code") that lets a browser offer the code only
 * on that site (the WebOTP API). It helps autofill; it can't stop a person
 * typing the code into a look-alike page.
 */
export function smsBody(code: string, host: string): string {
  return `AuthScope lab code: ${code}. Never share it: the lab will never ask for it.\n\n@${host} #${code}`;
}

/** Parses the origin-bound last line, if there is one. */
export function originBoundCode(body: string): { host: string; code: string } | undefined {
  const m = body.trim().split("\n").at(-1)?.match(/^@([^\s#]+) #([0-9A-Za-z]+)$/);
  return m ? { host: m[1]!, code: m[2]! } : undefined;
}

export function checkSimSwap(checked: boolean, changedMinutesAgo?: number): Check {
  const recent = changedMinutesAgo !== undefined && changedMinutesAgo < SIM_CHANGE_DAYS * 24 * 60;
  if (checked) {
    return recent
      ? { id: "sim-swap", label: "Asks the carrier about a recent SIM change first", status: "pass", detail: `the SIM changed ${Math.round(changedMinutesAgo!)} minutes ago: no code sent, the account asks for another factor and the owner is warned` }
      : { id: "sim-swap", label: "Asks the carrier about a recent SIM change first", status: "pass", detail: `no SIM change in the last ${SIM_CHANGE_DAYS} days` };
  }
  return {
    id: "sim-swap",
    label: "Asks the carrier about a recent SIM change first",
    status: recent ? "fail" : "warn",
    detail: recent
      ? `not asked: the SIM changed ${Math.round(changedMinutesAgo!)} minutes ago, and the code went to whoever holds it now`
      : "not asked: a code goes to whoever holds the number's SIM today",
    ruleId: "SMS-01",
  };
}

/** A stronger factor doesn't help if the code step also offers a text. */
export function checkWeakestFallback(hasStronger: boolean): Check {
  return hasStronger
    ? {
        id: "fallback",
        label: "The code step doesn't fall back to something weaker",
        status: "fail",
        detail: "the account has an authenticator app, but the code step offers \"text me a code\" too: an attacker picks the weakest",
        ruleId: "SMS-02",
      }
    : { id: "fallback", label: "The code step doesn't fall back to something weaker", status: "info", detail: "a text is this account's only second factor" };
}

export function checkTextLimits(limited: boolean): Check {
  return limited
    ? { id: "text-limit", label: "Texts are limited per number", status: "pass", detail: `${TEXT_LIMIT.texts} texts per ${TEXT_LIMIT.minutes} minutes per number: a script can't run up the bill or flood the phone` }
    : {
        id: "text-limit",
        label: "Texts are limited per number",
        status: "fail",
        detail: "no limit: every request is a text the app pays for, and a flood the owner has to read through",
        ruleId: "SMS-03",
      };
}

/** What NIST says about the phone network, attached to each SMS set-up. */
export const RESTRICTED: Check = {
  id: "nist-restricted",
  label: "Unrestricted authenticator (NIST SP 800-63B-4)",
  status: "info",
  detail:
    "no: the phone network is restricted. A service that uses it must offer an unrestricted alternative, explain the risk, check for SIM changes and porting, and plan to move users off it",
};

export function textingCost(texts: number): string {
  return `$${(texts * COST_PER_TEXT_USD).toLocaleString("en-US", { maximumFractionDigits: 0 })}`;
}
