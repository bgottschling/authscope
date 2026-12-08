import type { Check } from "../types.ts";
import { COMMON_PASSWORD_SET } from "./common.ts";

/**
 * NIST SP 800-63B-4: at least 15 characters when a password is the only
 * factor (8 when it's one factor of several), allow at least 64, check
 * against known-bad passwords, and never require composition (symbols,
 * digits, mixed case) or periodic changes.
 */
export interface PasswordPolicy {
  minLength: number;
  maxLength: number;
  blocklist: ReadonlySet<string>;
}

export const SINGLE_FACTOR_POLICY: PasswordPolicy = { minLength: 15, maxLength: 128, blocklist: COMMON_PASSWORD_SET };

/** Length in Unicode code points, as NIST counts it ("é" and "🔑" are one each). */
export function passwordLength(password: string): number {
  return [...password.normalize("NFKC")].length;
}

export function checkPasswordPolicy(password: string, opts: { username?: string; policy?: PasswordPolicy } = {}): Check[] {
  const policy = opts.policy ?? SINGLE_FACTOR_POLICY;
  const checks: Check[] = [];
  const length = passwordLength(password);
  const lowered = password.normalize("NFKC").toLowerCase();

  checks.push({
    id: "length",
    label: `At least ${policy.minLength} characters`,
    status: length >= policy.minLength ? "pass" : "fail",
    detail: `${length} characters${length >= policy.minLength ? "" : `; NIST asks for ${policy.minLength} when the password is the only factor`}`,
    ruleId: length >= policy.minLength ? undefined : "PW-03",
  });
  if (length > policy.maxLength) {
    checks.push({ id: "max-length", label: `At most ${policy.maxLength} characters`, status: "fail", detail: `${length} characters` });
  }

  const common = policy.blocklist.has(lowered);
  checks.push({
    id: "common",
    label: "Not a known common password",
    status: common ? "fail" : "pass",
    detail: common ? "it's on the list attackers try first, in stuffing, spraying and offline cracking" : `checked against ${policy.blocklist.size} common passwords`,
    ruleId: common ? "PW-03" : undefined,
  });

  const distinct = new Set(lowered).size;
  if (length > 0 && distinct <= 3) {
    checks.push({ id: "repetitive", label: "Not just a few repeated characters", status: "fail", detail: `it uses only ${distinct} different characters`, ruleId: "PW-03" });
  }

  const user = opts.username?.normalize("NFKC").toLowerCase();
  if (user && user.length >= 3 && lowered.includes(user)) {
    checks.push({ id: "username", label: "Doesn't contain the username", status: "fail", detail: "it contains the username, the first thing a targeted attacker tries", ruleId: "PW-03" });
  }

  checks.push({
    id: "composition",
    label: "No composition rules",
    status: "info",
    detail: "symbols, digits and mixed case aren't required: such rules push people to \"Password1!\" and NIST says not to impose them",
  });
  return checks;
}
