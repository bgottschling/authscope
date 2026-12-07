export type Protocol = "saml" | "oidc" | "passkey" | "session" | "radius";

/** One check in a ceremony or message: shown as a pass/fail row in the inspector. */
export interface Check {
  id: string;
  label: string;
  status: "pass" | "fail" | "warn" | "info" | "skip";
  /** What was compared, in plain words: "expected X, got Y". */
  detail?: string;
  /** The catalog rule that explains a failure, such as "PK-03". */
  ruleId?: string;
}

export type Severity = "error" | "warning" | "security" | "info";

export interface Evidence {
  label: string;
  expected?: string;
  actual?: string;
  note?: string;
}

/** A diagnosis: which known break this looks like, the evidence, and the fix. */
export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  protocol: Protocol;
  summary: string;
  evidence: Evidence[];
  fix: string;
  spec?: { label: string; url: string };
}

export function worst(checks: Check[]): Check["status"] {
  const order: Check["status"][] = ["fail", "warn", "pass", "info", "skip"];
  for (const s of order) if (checks.some((c) => c.status === s)) return s;
  return "skip";
}
