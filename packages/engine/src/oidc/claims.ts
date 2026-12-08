import type { Check } from "../types.ts";

export interface AccountClaimOptions {
  /** The app looks up or links accounts by email (instead of by iss + sub). */
  linksByEmail?: boolean;
}

/**
 * Which claims are safe to key an account on. `sub` is stable and unique per
 * issuer; `email` and `preferred_username` can change or be reused, and an
 * email is only the user's if the IdP says it checked it (OIDC-12).
 */
export function checkAccountClaims(payload: Record<string, unknown>, opts: AccountClaimOptions = {}): Check[] {
  const checks: Check[] = [];
  const iss = typeof payload.iss === "string" ? payload.iss : "";
  const sub = typeof payload.sub === "string" ? payload.sub : "";
  checks.push({
    id: "account-key",
    label: "Account keyed on iss + sub",
    status: iss && sub ? "pass" : "fail",
    detail: iss && sub ? `${sub} at ${iss}: stable even if the email or username changes` : "no sub claim: nothing stable identifies the user",
  });

  const email = typeof payload.email === "string" ? payload.email : undefined;
  if (!email) {
    checks.push({ id: "email-verified", label: "Email verified before it's trusted", status: "skip", detail: "no email claim (ask for the email scope)" });
    return checks;
  }
  const verified = payload.email_verified === true;
  checks.push({
    id: "email-verified",
    label: "Email verified before it's trusted",
    status: verified ? "pass" : opts.linksByEmail ? "fail" : "warn",
    detail: verified
      ? `${email}: the IdP confirmed the user controls it (email_verified: true)`
      : `${email} is unverified (email_verified: ${String(payload.email_verified ?? "missing")}): anyone can sign up at the IdP with someone else's address, so ${
          opts.linksByEmail ? "linking on it hands that person's account to them" : "don't use it to find or link an account"
        }`,
    ruleId: verified ? undefined : "OIDC-12",
  });
  return checks;
}
