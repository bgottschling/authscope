// Checks for one-time codes: how the server keeps the TOTP secret, how wide a
// window it accepts, whether a code works twice, and how many guesses an
// attacker who already has the password gets.

import type { Check } from "../types.ts";
import { DEFAULT_THROTTLE, delayAfter, formatLongDuration, type ThrottlePolicy } from "../password/attack.ts";

export type CodeThrottle = "account" | "attempt" | "off";

/** Wrong codes allowed per sign-in attempt before it must start over, as in the AuthQuake case. */
export const PER_ATTEMPT_LIMIT = 10;

export interface CodeSpace {
  digits: number;
  /** Steps accepted either side of now. */
  window: number;
}

/** Codes valid at any moment: one per step in the window. */
export const validCodes = (s: CodeSpace) => 2 * s.window + 1;

/** Chance that one random guess is right. */
export const perGuess = (s: CodeSpace) => validCodes(s) / 10 ** s.digits;

/** Chance that at least one of this many random guesses is right. */
export function guessChance(guesses: number, s: CodeSpace): number {
  return 1 - Math.exp(guesses * Math.log1p(-perGuess(s)));
}

/** Guesses needed on average. */
export const expectedGuesses = (s: CodeSpace) => Math.round(1 / perGuess(s));

/** The most guesses throttling allows against one account in this many seconds. */
export function guessesWithin(seconds: number, p: ThrottlePolicy = DEFAULT_THROTTLE): number {
  let t = 0;
  let n = 0;
  while (t <= seconds && n < 10_000_000) {
    n++;
    t += delayAfter(n, p);
  }
  return n;
}

/** A probability in words: "0.03%, about 1 in 3,000", "52%", "more than 99.9%". */
export function formatChance(p: number): string {
  if (p >= 0.999) return "more than 99.9%";
  if (p >= 0.1) return `${Math.round(p * 100)}%`;
  if (p >= 0.01) return `${(p * 100).toFixed(1)}%`;
  const oneIn = Math.round(1 / p);
  return `${(p * 100).toPrecision(1)}%, about 1 in ${oneIn.toLocaleString("en-US")}`;
}

export function checkSecretLength(bytes: number): Check {
  const bits = bytes * 8;
  if (bits >= 160) return { id: "secret-length", label: "Secret is at least 128 bits", status: "pass", detail: `${bits} bits from a CSPRNG, the length RFC 4226 recommends` };
  if (bits >= 128) return { id: "secret-length", label: "Secret is at least 128 bits", status: "pass", detail: `${bits} bits, RFC 4226's minimum (160 is recommended)` };
  return { id: "secret-length", label: "Secret is at least 128 bits", status: "fail", detail: `${bits} bits: RFC 4226 requires at least 128`, ruleId: "TOTP-05" };
}

export function checkSecretStorage(encrypted: boolean): Check {
  return encrypted
    ? {
        id: "secret-storage",
        label: "Secret is encrypted at rest",
        status: "pass",
        detail: "AES-256-GCM under a key kept outside the database: a copy of the table is ciphertext",
      }
    : {
        id: "secret-storage",
        label: "Secret is encrypted at rest",
        status: "fail",
        detail: "plain text: the server must read it back to check codes, so it can't be hashed like a password, and whoever copies the table makes valid codes forever",
        ruleId: "TOTP-01",
      };
}

export function checkReplay(enabled: boolean): Check {
  return enabled
    ? { id: "replay", label: "A code works only once", status: "pass", detail: "the server remembers the newest step it accepted and refuses it, and anything older, next time" }
    : {
        id: "replay",
        label: "A code works only once",
        status: "fail",
        detail: "a code someone watched you type, or a phishing page relayed, still works until its window ends",
        ruleId: "TOTP-02",
      };
}

export function checkWindow(window: number, period = 30): Check {
  const n = validCodes({ digits: 6, window });
  if (window === 0) {
    return { id: "window", label: "Accepts a little clock drift, no more", status: "info", detail: "only the current code: a phone clock a few seconds off, or a slow typist at the turn of a period, fails" };
  }
  if (window === 1) {
    return { id: "window", label: "Accepts a little clock drift, no more", status: "pass", detail: `the previous, current and next code: up to ${period} s of drift, ${n} codes valid at once` };
  }
  return {
    id: "window",
    label: "Accepts a little clock drift, no more",
    status: "warn",
    detail: `${n} codes valid at once, each for up to ${formatLongDuration(n * period)}: guessing is ${n} times easier than with one, and a stolen code lasts longer`,
    ruleId: "TOTP-04",
  };
}

/** Wrong-code limits, with what each leaves an attacker who already has the password. */
export function checkCodeThrottling(mode: CodeThrottle, s: CodeSpace, p: ThrottlePolicy = DEFAULT_THROTTLE): Check {
  const label = "Wrong codes are limited per account";
  if (mode === "account") {
    const perDay = guessesWithin(86_400, p);
    return {
      id: "code-throttle",
      label,
      status: "pass",
      detail: `${p.freeAttempts} free tries, then the wait doubles up to ${formatLongDuration(p.maxDelaySeconds)}: about ${perDay} guesses a day, a ${formatChance(guessChance(perDay, s))} chance a day`,
    };
  }
  if (mode === "attempt") {
    return {
      id: "code-throttle",
      label,
      status: "fail",
      detail: `${PER_ATTEMPT_LIMIT} wrong codes per sign-in, but signing in again with the password starts the count over: no limit for someone who has the password (the AuthQuake flaw, 2024)`,
      ruleId: "TOTP-03",
    };
  }
  return {
    id: "code-throttle",
    label,
    status: "fail",
    detail: `no limit: about ${expectedGuesses(s).toLocaleString("en-US")} guesses find a valid code on average`,
    ruleId: "TOTP-03",
  };
}

/** TOTP stops a stolen password, not a phishing page that asks for the code too. */
export const PHISHABLE: Check = {
  id: "phishing",
  label: "Phishing-resistant",
  status: "info",
  detail: "no: the code isn't tied to this site, so a fake page can ask for it and relay it within its 30 seconds. Passkeys are.",
};
