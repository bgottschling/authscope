// Checks for what gets sent by email: sign-in codes, magic links, and
// password-reset links. Each rule names the setting that causes it.

import type { Check } from "../types.ts";
import { formatChance } from "../otp/checks.ts";

/** Wrong tries allowed per emailed code, and codes sent per account per hour, when limits are on. */
export const EMAIL_CODE_LIMITS = { triesPerCode: 5, codesPerHour: 5, codeMinutes: 10 } as const;

/** The most guesses an attacker gets at emailed codes in a day, under the limits or without them. */
export function emailGuessesPerDay(limited: boolean, guessesPerSecond: number): number {
  if (limited) return EMAIL_CODE_LIMITS.triesPerCode * EMAIL_CODE_LIMITS.codesPerHour * 24;
  return guessesPerSecond * 86_400;
}

/** Chance that this many guesses find one 6-digit code (codes don't repeat within one code's life). */
export function emailGuessChance(guesses: number, digits = 6): number {
  return Math.min(1, 1 - Math.exp(guesses * Math.log1p(-1 / 10 ** digits)));
}

export function checkEmailCodeLimits(limited: boolean, guessesPerSecond: number): Check {
  const perDay = emailGuessesPerDay(limited, guessesPerSecond);
  const chance = formatChance(emailGuessChance(perDay));
  return limited
    ? {
        id: "code-limits",
        label: "Wrong codes and new codes are limited",
        status: "pass",
        detail: `${EMAIL_CODE_LIMITS.triesPerCode} tries per code, ${EMAIL_CODE_LIMITS.codesPerHour} codes an hour: ${perDay} guesses a day, a ${chance} chance a day`,
      }
    : {
        id: "code-limits",
        label: "Wrong codes and new codes are limited",
        status: "fail",
        detail: `no limit: a code lives ${EMAIL_CODE_LIMITS.codeMinutes} minutes, and at ${guessesPerSecond} guesses a second each one has a ${formatChance(emailGuessChance(guessesPerSecond * 60 * EMAIL_CODE_LIMITS.codeMinutes))} chance of being found`,
        ruleId: "EMAIL-01",
      };
}

export function checkLinkOnGet(oneClick: boolean): Check {
  return oneClick
    ? {
        id: "link-get",
        label: "Opening the link doesn't sign in by itself",
        status: "fail",
        detail: "the GET signs in: a mail scanner that opens every link uses the token up, or gets the session itself",
        ruleId: "EMAIL-02",
      }
    : {
        id: "link-get",
        label: "Opening the link doesn't sign in by itself",
        status: "pass",
        detail: "the GET shows a page with a button; only the POST it sends signs in, and scanners don't press buttons",
      };
}

export function checkLinkBinding(bound: boolean): Check {
  return bound
    ? {
        id: "link-binding",
        label: "Only the browser that asked can use the link",
        status: "pass",
        detail: "the request set a cookie; the link works only alongside it, so a link sent to someone else is useless to them",
      }
    : {
        id: "link-binding",
        label: "Only the browser that asked can use the link",
        status: "warn",
        detail: "any browser can use it: an attacker can request a link for their own account and get you to open it (login CSRF)",
        ruleId: "EMAIL-03",
      };
}

/** The reset link must point at the real site, whatever Host header the request carried. */
export function checkResetLinkOrigin(link: string, expectedOrigin: string): Check {
  let origin = "";
  try {
    origin = new URL(link).origin;
  } catch {
    /* an unparseable link fails below */
  }
  return origin === expectedOrigin
    ? { id: "link-origin", label: "The link points at the real site", status: "pass", detail: `${origin}, from the app's configuration, not from the request` }
    : {
        id: "link-origin",
        label: "The link points at the real site",
        status: "fail",
        detail: `${origin || link}: built from the request's Host header, which the attacker chose. Whoever owns that host receives the token when the victim clicks.`,
        ruleId: "RESET-01",
      };
}

export function checkResetToken(singleUse: boolean, minutes: number): Check {
  return singleUse
    ? { id: "reset-token", label: "The link works once, briefly", status: "pass", detail: `single use, ${minutes} minutes, and a new request or a reset cancels the others` }
    : {
        id: "reset-token",
        label: "The link works once, briefly",
        status: "fail",
        detail: `reusable for ${Math.round(minutes / 60 / 24)} days: an old email in a breached mailbox, a proxy log or browser history still resets the password`,
        ruleId: "RESET-02",
      };
}

export function checkSessionsAfterReset(signOutEverywhere: boolean, others: number): Check {
  if (signOutEverywhere) {
    return { id: "sessions", label: "A reset signs out everywhere", status: "pass", detail: `${others} other ${others === 1 ? "session" : "sessions"} ended: whoever had one is out` };
  }
  return {
    id: "sessions",
    label: "A reset signs out everywhere",
    status: others > 0 ? "fail" : "warn",
    detail: `${others} other ${others === 1 ? "session stays" : "sessions stay"} signed in: an attacker with a stolen cookie keeps the account after the owner resets`,
    ruleId: "RESET-03",
  };
}

/** "If an account exists" for every request, and the same timing: the email goes out after the answer. */
export function checkUniformAnswer(leaky: boolean, flow: string): Check {
  return leaky
    ? {
        id: "same-answer",
        label: "The answer doesn't say whether the account exists",
        status: "fail",
        detail: `${flow} answers "no account with that email" for unknown addresses, and sends mail before answering, so real ones are slower too`,
        ruleId: "PW-05",
      }
    : {
        id: "same-answer",
        label: "The answer doesn't say whether the account exists",
        status: "pass",
        detail: `${flow} answers "if an account exists, we sent an email" either way, and sends after answering`,
      };
}
