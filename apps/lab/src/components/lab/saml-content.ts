import type { Term } from "./modules";

export type SamlAttack = "unsigned" | "wrap" | "comment" | "own-key" | "audience" | "replay" | "expired" | "xxe";

export interface SpSettings {
  requireSignature: boolean;
  signedElementOnly: boolean;
  fullNameIdText: boolean;
  replayCache: boolean;
  checkAudience: boolean;
  checkTime: boolean;
  pinnedKey: boolean;
  allowUnsolicited: boolean;
}

export type SettingKey = keyof SpSettings;

export const SAFE: SpSettings = {
  requireSignature: true,
  signedElementOnly: true,
  fullNameIdText: true,
  replayCache: true,
  checkAudience: true,
  checkTime: true,
  pinnedKey: true,
  allowUnsolicited: false,
};

/** The SP's checks in the order it runs them. allowUnsolicited is the one that weakens the SP when on. */
export const CHECKS: readonly (readonly [SettingKey, string])[] = [
  ["requireSignature", "Require a signature"],
  ["pinnedKey", "Verify with the IdP's key, not one in the message"],
  ["signedElementOnly", "Read only the assertion the signature covers"],
  ["checkAudience", "Check audience and recipient"],
  ["checkTime", "Check the time window"],
  ["allowUnsolicited", "Accept IdP-initiated responses"],
  ["fullNameIdText", "Read the whole NameID"],
  ["replayCache", "Remember assertion IDs (replay cache)"],
];

/** A setting's safe value is the defense; this says whether it is weakened in s. */
export const weakened = (s: SpSettings, k: SettingKey) => s[k] !== SAFE[k];

export interface SamlAttackInfo {
  id: SamlAttack;
  rule: string;
  title: string;
  goal: string;
  how: string;
  /** The checks this attack needs weakened, in the order the SP meets them. */
  defenses: SettingKey[];
  /** The normal run the attack copies from, when it needs one. */
  needs?: string;
  hints: string[];
}

export const SAML_ATTACKS: readonly SamlAttackInfo[] = [
  {
    id: "unsigned",
    rule: "SAML-01",
    title: "Strip the signature",
    goal: "Sign in as admin. You have one account at the IdP: mallory.",
    how: "The attacker signs in as mallory, deletes the signature from the response and changes the name to admin.",
    defenses: ["requireSignature"],
    hints: ["Without a signature, what tells the SP who wrote the message?", "Delete <ds:Signature> and change NameID to admin. Nothing else has to change."],
  },
  {
    id: "wrap",
    rule: "SAML-02",
    title: "Signature wrapping",
    goal: "Sign in as admin. You have one account at the IdP: mallory.",
    how: "The attacker copies their own signed assertion, makes the copy say admin and puts it first. The signature still covers the original.",
    defenses: ["signedElementOnly"],
    hints: [
      "Look at what the signature covers, then at what the SP reads.",
      "The signature names one assertion by its ID. Nothing stops a second assertion from sitting in front of it.",
    ],
  },
  {
    id: "comment",
    rule: "SAML-03",
    title: "A comment inside NameID",
    goal: "Sign in as admin. You registered admin.evil at the IdP, an ordinary account.",
    how: "The attacker puts a comment inside their own name, admin<!---->.evil. The signature is computed without comments, so it still verifies.",
    defenses: ["fullNameIdText"],
    hints: ["The signature ignores comments. Does the SP read the name the way the signature saw it?", "An SP that reads only the first piece of text in NameID stops at the comment."],
  },
  {
    id: "replay",
    rule: "SAML-04",
    title: "Replay a captured response",
    goal: "Sign in as you, with a copy of the response your browser posted.",
    how: "The attacker posts a copy of your last SAML response, from browser history, a proxy log or a shared computer.",
    defenses: ["replayCache", "allowUnsolicited"],
    needs: "Start a sign-in at the lab IdP first. A response to the SP's own request names that request, and the SP takes each answer once, so only an IdP-initiated response can be copied.",
    hints: ["The copy is genuine, signed and inside its time window. What makes the second use different?", "An SP that remembers assertion IDs can refuse the second one."],
  },
  {
    id: "audience",
    rule: "SAML-05",
    title: "A response meant for another app",
    goal: "Sign in here as admin, with admin's sign-in to another app.",
    how: "Admin signs in to other-app.example, which trusts the same IdP. The attacker runs that app and posts admin's response here instead.",
    defenses: ["checkAudience", "allowUnsolicited"],
    hints: ["The response is genuine and signed. Who was it for?", "Audience and Recipient name the app the IdP meant it for."],
  },
  {
    id: "expired",
    rule: "SAML-06",
    title: "An expired assertion",
    goal: "Sign in as you an hour later, with an old copy of your response.",
    how: "The attacker keeps a copy of your response and posts it an hour later, long after the five minutes it was issued for.",
    defenses: ["checkTime", "replayCache", "allowUnsolicited"],
    needs: "Start a sign-in at the lab IdP first: the attacker needs a response to copy.",
    hints: ["Every assertion says when it stops being valid. Who reads that?", "NotOnOrAfter is five minutes after the IdP signed it."],
  },
  {
    id: "own-key",
    rule: "SAML-07",
    title: "Sign it with your own key",
    goal: "Sign in as admin, without any account at the IdP.",
    how: "The attacker writes an assertion for admin, signs it with a key of their own and puts that key in the message.",
    defenses: ["pinnedKey"],
    hints: ["Which key does the SP use to check the signature?", "A key that arrives inside the message only proves the message agrees with itself."],
  },
  {
    id: "xxe",
    rule: "XXE",
    title: "An external entity in the XML",
    goal: "Read a file from the server, through the NameID.",
    how: "The attacker adds a DOCTYPE that declares an external entity and uses it as the name. A parser that resolved it would put a server file in the NameID.",
    defenses: [],
    hints: ["The SP parses the XML before it can check anything. What could the parser be made to do?", "The lab refuses any DOCTYPE before parsing; there is no setting that allows it."],
  },
];

export const attackInfo = (id: SamlAttack) => SAML_ATTACKS.find((a) => a.id === id)!;

/** The SP an attack is shown against: every check on except the ones this attack needs off. */
export function vulnerable(id: SamlAttack): SpSettings {
  const s = { ...SAFE };
  for (const k of attackInfo(id).defenses) s[k] = !SAFE[k];
  return s;
}

export const SAML_TERMS: readonly Term[] = [
  { term: "SP", match: /\bSP\b|AuthScope app|\/api\/saml\/acs/i, text: "Service provider: the app being signed in to. Here, the lab." },
  { term: "IdP", match: /\bIdP\b|Keycloak|mock IdP/i, text: "Identity provider: checks who you are and signs a statement saying so." },
  { term: "AuthnRequest", match: /AuthnRequest/, text: "The SP's request for a sign-in. Its ID must come back in the response." },
  { term: "Redirect binding", match: /302|SAMLRequest|deflated/i, text: "A SAML message carried in the URL of a redirect." },
  { term: "POST binding", match: /POST \/api\/saml|posts it/i, text: "A SAML message carried in a form the browser submits." },
  { term: "ACS", match: /\/api\/saml\/acs/, text: "Assertion consumer service: the SP address that receives responses." },
  { term: "Assertion", match: /assertion/i, text: "The IdP's statement: who, for which app, until when." },
  { term: "Signature", match: /signature|signs|signed/i, text: "Proof the IdP wrote it. A Reference URI names, by ID, the element it covers." },
  { term: "NameID", match: /NameID|admin|mallory/i, text: "The user's identifier inside an assertion." },
  { term: "InResponseTo", match: /InResponseTo|Checks the response/i, text: "The request ID a response answers. It ties the response to this browser." },
  { term: "Audience", match: /audience|another app/i, text: "The app an assertion was issued for. Any other app should refuse it." },
  { term: "KeyInfo", match: /own key|KeyInfo/i, text: "A key or certificate carried inside the signature. The SP should never trust it." },
  { term: "Replay cache", match: /copy|replay/i, text: "The assertion IDs an SP has already accepted, kept until they expire." },
  { term: "XXE", match: /DOCTYPE|entity/i, text: "XML external entity: a parser that fetches files or URLs a message names." },
];
