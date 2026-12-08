import type { Check } from "../types.ts";

/**
 * Per-account throttling: a few free failures, then each failure doubles the
 * wait, up to a cap. NIST allows at most 100 consecutive failures per account;
 * waits that grow (rather than a hard lockout) keep an attacker from locking
 * a real user out for long.
 */
export interface ThrottlePolicy {
  freeAttempts: number;
  baseDelaySeconds: number;
  maxDelaySeconds: number;
}

export const DEFAULT_THROTTLE: ThrottlePolicy = { freeAttempts: 5, baseDelaySeconds: 1, maxDelaySeconds: 15 * 60 };

/** Seconds the account waits after this many consecutive failures (0 while they're free). */
export function delayAfter(failures: number, p: ThrottlePolicy = DEFAULT_THROTTLE): number {
  if (failures < p.freeAttempts) return 0;
  return Math.min(p.baseDelaySeconds * 2 ** (failures - p.freeAttempts), p.maxDelaySeconds);
}

/** The least time an attacker needs to make this many guesses against one account. */
export function secondsToGuess(guesses: number, p: ThrottlePolicy = DEFAULT_THROTTLE): number {
  let total = 0;
  for (let failures = 1; failures < guesses; failures++) total += delayAfter(failures, p);
  return total;
}

export function checkThrottling(enabled: boolean, guesses: number, p: ThrottlePolicy = DEFAULT_THROTTLE): Check {
  return enabled
    ? {
        id: "throttle",
        label: "Online guessing is throttled",
        status: "pass",
        detail: `${p.freeAttempts} free tries, then the wait doubles up to ${formatLongDuration(p.maxDelaySeconds)}: ${guesses} guesses take at least ${formatLongDuration(secondsToGuess(guesses, p))}`,
      }
    : { id: "throttle", label: "Online guessing is throttled", status: "fail", detail: "no limit: the attacker guesses as fast as the server answers", ruleId: "PW-04" };
}

/**
 * Guesses needed to brute-force a random password of this length drawn from
 * the kinds of characters it uses, as a power of ten. People don't choose
 * randomly, so wordlists and rules find real passwords far sooner.
 */
export function bruteForceLog10(password: string): number {
  let charset = 0;
  if (/[a-z]/.test(password)) charset += 26;
  if (/[A-Z]/.test(password)) charset += 26;
  if (/[0-9]/.test(password)) charset += 10;
  if (/[^A-Za-z0-9]/.test(password)) charset += /[^\x20-\x7e]/.test(password) ? 100 : 33;
  return [...password].length * Math.log10(Math.max(charset, 1));
}

/** Seconds for 10^log10Guesses guesses at this rate, in words. */
export function crackTime(log10Guesses: number, guessesPerSecond: number): string {
  const log10Seconds = log10Guesses - Math.log10(guessesPerSecond);
  if (log10Seconds > Math.log10(1e9 * 365.25 * 86400)) return "longer than a billion years";
  return formatLongDuration(10 ** log10Seconds);
}

export function formatLongDuration(seconds: number): string {
  if (seconds < 1) return `${Math.max(1, Math.round(seconds * 1000))} ms`;
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h`;
  const days = seconds / 86400;
  if (days < 730) return `${Math.round(days)} days`;
  const years = days / 365.25;
  return years < 1e6 ? `${Math.round(years).toLocaleString("en-US")} years` : `${(years / 1e6).toPrecision(2)} million years`;
}
