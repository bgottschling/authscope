import type { Check } from "@authscope/engine";

export type Actor = "browser" | "authenticator" | "app" | "database" | "mail" | "carrier" | "idp" | "labidp" | "verifier" | "attacker";

export const ACTORS: { id: Actor; label: string }[] = [
  { id: "browser", label: "Browser" },
  { id: "authenticator", label: "Authenticator" },
  { id: "app", label: "AuthScope app" },
  { id: "database", label: "Lab database" },
  { id: "mail", label: "Mail server" },
  { id: "carrier", label: "Phone network" },
  { id: "idp", label: "Keycloak" },
  { id: "labidp", label: "Lab IdP (mock)" },
  { id: "verifier", label: "Mock verifier" },
  { id: "attacker", label: "Attacker" },
];

/** One arrow in the sequence diagram. */
export interface FlowEvent {
  id: string;
  runId: string;
  at: number;
  from: Actor;
  to: Actor;
  label: string;
  kind: "request" | "response" | "note" | "attack";
  /** Decoded fields shown in the inspector. Secrets are masked before they get here. */
  payload?: Record<string, unknown>;
  checks?: Check[];
  status?: "pass" | "fail" | "warn" | "info";
  traceId?: string;
}

export type Flow = "register" | "login" | "oidc" | "verify" | "session";

export const RUN_ID = /^[A-Za-z0-9_-]{8,64}$/;
