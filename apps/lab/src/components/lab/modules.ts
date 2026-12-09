export const MODULES = [
  { id: "passwords", label: "Passwords" },
  { id: "totp", label: "Authenticator app" },
  { id: "sms", label: "SMS" },
  { id: "email", label: "Email and reset" },
  { id: "oidc", label: "OIDC" },
  { id: "saml", label: "SAML 2.0" },
  { id: "passkeys", label: "Passkeys" },
  { id: "relay", label: "Phishing relay" },
  { id: "session", label: "After sign-in" },
] as const;

export type ModuleId = (typeof MODULES)[number]["id"];

export const DEFAULT_MODULE: ModuleId = "saml";

export const isModule = (v: unknown): v is ModuleId => MODULES.some((m) => m.id === v);

/** Actions that carry on the run already open rather than start one: the second half of a sign-in. */
export const CONTINUES = new Set(["totp-confirm", "totp-verify", "sms-confirm", "sms-send", "sms-verify", "email-verify"]);

/** Actions that are attacks whatever their events say. */
export const isAttackAction = (name: string) => /attack|^relay$|^replay$/.test(name);

/** A term and what it means, shown when the step on stage mentions it. */
export interface Term {
  term: string;
  match: RegExp;
  text: string;
}
