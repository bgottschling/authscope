// What a service provider checks before it trusts a SAML Response, in order,
// with each check switchable so the lab can show the attack it lets through.
// With every check on (SAFE_SP), a careful SP refuses at the first failure.
// A check switched off still runs and reports what it would have caught, and
// the message goes on as a careless SP would let it.

import * as xmldsig from "xmldsigjs";
import type { Check } from "../types.ts";
import { parseResponse, type ParsedAssertion, type ParsedResponse } from "./parse.ts";
import { DoctypeRefused, NS, descendants, xmlSetup } from "./xml.ts";

export interface SpSettings {
  /** Refuse a message with no signature at all (SAML-01). */
  requireSignature: boolean;
  /** Read only the assertion the signature covers, and only if it is the one assertion (SAML-02). */
  signedElementOnly: boolean;
  /** Read NameID's whole text, not just the part before a comment (SAML-03). */
  fullNameIdText: boolean;
  /** Remember assertion IDs until they expire and refuse a second use (SAML-04; the caller keeps the cache). */
  replayCache: boolean;
  /** Audience, Recipient and Destination must name this SP (SAML-05). */
  checkAudience: boolean;
  /** NotBefore and NotOnOrAfter, with a little clock skew (SAML-06). */
  checkTime: boolean;
  /** Verify with the IdP's configured key, never one carried in the message (SAML-07). */
  pinnedKey: boolean;
  /** Accept responses no request of ours asked for, as IdP-initiated sign-in sends (SAML-08). */
  allowUnsolicited: boolean;
}

export const SAFE_SP: SpSettings = {
  requireSignature: true,
  signedElementOnly: true,
  fullNameIdText: true,
  replayCache: true,
  checkAudience: true,
  checkTime: true,
  pinnedKey: true,
  allowUnsolicited: false,
};

export interface SpContext {
  idpEntityId: string;
  /** The IdP's signing key, from its metadata or configuration. Must be extractable: xmldsigjs re-imports it. */
  idpKey: CryptoKey;
  spEntityId: string;
  acsUrl: string;
  /** The SP's clock, in milliseconds. */
  now: number;
  skewSeconds?: number;
  /** Whether InResponseTo names a request this SP sent and hasn't seen answered. Undefined when there's none. */
  requestPending?: boolean;
}

export interface SpResult {
  accepted: boolean;
  subject?: string;
  assertion?: ParsedAssertion;
  response?: ParsedResponse;
  checks: Check[];
  /** The check that stopped it, when refused. */
  refusedBy?: Check;
}

const pass = (id: string, label: string, detail: string): Check => ({ id, label, status: "pass", detail });
const fail = (id: string, label: string, detail: string, ruleId?: string): Check => ({ id, label, status: "fail", detail, ruleId });
const warn = (id: string, label: string, detail: string, ruleId?: string): Check => ({ id, label, status: "warn", detail, ruleId });

const LABEL = {
  doctype: "No DOCTYPE (no external entities)",
  issuer: "Issued by the trusted IdP",
  status: "Status is Success",
  signed: "The assertion is signed",
  wrapping: "The SP reads the assertion the signature covers",
  key: "Verified with the IdP's own key",
  request: "Answers a request this SP sent",
  audience: "Meant for this SP",
  time: "Inside its time window",
  nameId: "NameID read whole",
  replay: "Not used before",
};

/** Verifies one ds:Signature; xmldsigjs throws on a bad digest, which counts as invalid. */
async function verifySignature(doc: Document, sig: Element, key?: CryptoKey): Promise<{ valid: boolean; covers: string[]; error?: string }> {
  const covers = descendants(sig, NS.ds, "Reference").map((r) => (r.getAttribute("URI") ?? "").replace(/^#/, ""));
  try {
    const sx = new xmldsig.SignedXml(doc);
    sx.LoadXml(sig);
    return { valid: await sx.Verify(key), covers };
  } catch (e) {
    return { valid: false, covers, error: (e as Error).message.replace(/^XMLJS\d+: /, "") };
  }
}

export async function evaluateResponse(xml: string, ctx: SpContext, s: SpSettings = SAFE_SP): Promise<SpResult> {
  xmlSetup();
  const checks: Check[] = [];
  const refuse = (c: Check): SpResult => {
    checks.push(c);
    return { accepted: false, checks, refusedBy: c };
  };

  let r: ParsedResponse;
  try {
    r = parseResponse(xml);
  } catch (e) {
    if (e instanceof DoctypeRefused) return refuse(pass("doctype", LABEL.doctype, "refused before parsing: a DTD could declare an entity that reads a server file or a URL (XXE)"));
    return refuse(pass("parse", "Well-formed SAML Response", `refused: ${(e as Error).message}`));
  }
  checks.push(pass("doctype", LABEL.doctype, "none"));

  const issuer = r.issuer ?? r.assertions[0]?.issuer;
  if (issuer !== ctx.idpEntityId) return refuse(pass("issuer", LABEL.issuer, `refused: issuer "${issuer ?? "(none)"}" isn't the IdP this SP trusts`));
  checks.push(pass("issuer", LABEL.issuer, issuer));
  if (r.statusCode !== "urn:oasis:names:tc:SAML:2.0:status:Success") return refuse(pass("status", LABEL.status, `refused: ${r.statusCode ?? "no status"}`));
  if (r.assertions.length === 0) return refuse(pass("assertion", "Has an assertion", "refused: no assertion (an encrypted one isn't supported here)"));

  // ---- Signatures, and which assertion they cover ----
  const key = s.pinnedKey ? ctx.idpKey : undefined;
  const allSigs = descendants(r.doc, NS.ds, "Signature");
  let a: ParsedAssertion;
  if (allSigs.length === 0) {
    if (s.requireSignature) return refuse(pass("signed", LABEL.signed, "refused: no signature anywhere in the message"));
    checks.push(fail("signed", LABEL.signed, "no signature at all, accepted anyway: anyone can write this message", "SAML-01"));
    a = r.assertions[0]!;
  } else if (s.signedElementOnly) {
    if (r.assertions.length !== 1) {
      return refuse(pass("wrapping", LABEL.wrapping, `refused: ${r.assertions.length} assertions in one message; signature wrapping hides an unsigned one beside the signed one`));
    }
    const only = r.assertions[0]!;
    const ids = descendants(r.doc, "*", "*").map((e) => e.getAttribute("ID")).filter(Boolean);
    if (new Set(ids).size !== ids.length) return refuse(pass("wrapping", LABEL.wrapping, "refused: two elements share an ID, so a reference could point at either"));
    if (only.element.parentNode !== r.element) return refuse(pass("wrapping", LABEL.wrapping, "refused: the assertion isn't where the schema puts it (a direct child of Response)"));
    const candidates = [
      ...(only.signature ? [{ sig: only.signature, target: only.id, what: "the assertion" }] : []),
      ...(r.signature ? [{ sig: r.signature, target: r.id, what: "the whole response" }] : []),
    ];
    if (candidates.length === 0) {
      if (s.requireSignature) return refuse(pass("signed", LABEL.signed, "refused: the signatures in this message don't sit on the assertion or the response"));
      checks.push(fail("signed", LABEL.signed, "no signature on the assertion or the response, accepted anyway", "SAML-01"));
    } else {
      let good: (typeof candidates)[number] | undefined;
      let why = "";
      for (const c of candidates) {
        const v = await verifySignature(r.doc, c.sig, key);
        if (v.valid && v.covers.length === 1 && v.covers[0] === c.target) {
          good = c;
          break;
        }
        why = v.error ?? (v.valid ? `it covers #${v.covers.join(", #")}, not #${c.target}` : "the signature value doesn't verify");
      }
      if (!good) return refuse(pass("signed", LABEL.signed, `refused: ${why}`));
      checks.push(pass("signed", LABEL.signed, `a valid signature covers ${good.what} (#${good.target})`));
      checks.push(pass("wrapping", LABEL.wrapping, "one assertion, and it's the element the signature covers"));
    }
    a = only;
  } else {
    // The careless way: "is some signature in here valid?", then read the first assertion.
    const v = await verifySignature(r.doc, allSigs[0]!, key);
    if (!v.valid) return refuse(pass("signed", LABEL.signed, `refused: ${v.error ?? "the signature doesn't verify"}`));
    a = r.assertions[0]!;
    checks.push(pass("signed", LABEL.signed, `a valid signature covers #${v.covers.join(", #")}`));
    const covered = v.covers.includes(a.id) || (v.covers.includes(r.id) && a.element.parentNode === r.element);
    checks.push(
      covered
        ? warn("wrapping", LABEL.wrapping, "it happens to: but the SP never checked which element the signature covers", "SAML-02")
        : fail("wrapping", LABEL.wrapping, `the signature covers #${v.covers.join(", #")}, but the SP read #${a.id || "(no ID)"}, an unsigned assertion (signature wrapping)`, "SAML-02"),
    );
  }

  // ---- Whose key ----
  if (!s.pinnedKey && allSigs.length > 0) {
    const sig = a.signature ?? r.signature ?? allSigs[0]!;
    const withIdp = await verifySignature(r.doc, sig, ctx.idpKey);
    checks.push(
      withIdp.valid
        ? warn("key", LABEL.key, "verified with the key inside the message; it happens to be the IdP's, but a forger's would pass too", "SAML-07")
        : fail("key", LABEL.key, "verified with the key the message carried: the IdP's key doesn't verify it, so whoever signed it isn't the IdP", "SAML-07"),
    );
  } else if (allSigs.length > 0 && checks.some((c) => c.id === "signed" && c.status === "pass")) {
    checks.push(pass("key", LABEL.key, "the key from the IdP's metadata; a key inside the message is ignored"));
  }

  // ---- Who it's for ----
  const forUs = a.audiences.includes(ctx.spEntityId) && a.recipient === ctx.acsUrl && (!r.destination || r.destination === ctx.acsUrl);
  const where = `audience ${a.audiences.join(", ") || "(none)"}, recipient ${a.recipient ?? "(none)"}`;
  if (forUs) checks.push(pass("audience", LABEL.audience, where));
  else if (s.checkAudience) return refuse(pass("audience", LABEL.audience, `refused: ${where}; this SP is ${ctx.spEntityId}`));
  else checks.push(fail("audience", LABEL.audience, `${where}: issued to another app, accepted here anyway`, "SAML-05"));

  // ---- When ----
  const skew = (ctx.skewSeconds ?? 120) * 1000;
  const until = Math.min(a.notOnOrAfter ?? Infinity, a.confirmationNotOnOrAfter ?? Infinity);
  const early = a.notBefore !== undefined && ctx.now + skew < a.notBefore;
  const late = until !== Infinity && ctx.now - skew >= until;
  const window = `valid ${a.notBefore ? new Date(a.notBefore).toISOString() : "(any time)"} to ${until !== Infinity ? new Date(until).toISOString() : "(no end)"}`;
  if (!early && !late) checks.push(pass("time", LABEL.time, `${window}, with ${skew / 1000} s of clock skew allowed`));
  else if (s.checkTime) return refuse(pass("time", LABEL.time, `refused: ${early ? "not valid yet" : "expired"} (${window})`));
  else checks.push(fail("time", LABEL.time, `${early ? "not valid yet" : "expired"} (${window}), accepted anyway`, "SAML-06"));

  // ---- Which request it answers ----
  const inResponseTo = r.inResponseTo ?? a.confirmationInResponseTo;
  if (inResponseTo) {
    if (!ctx.requestPending) return refuse(pass("request", LABEL.request, `refused: InResponseTo ${inResponseTo} names no request this SP is waiting on`));
    checks.push(pass("request", LABEL.request, `InResponseTo ${inResponseTo}`));
  } else if (s.allowUnsolicited) {
    checks.push(warn("request", LABEL.request, "unsolicited (IdP-initiated), accepted: nothing ties it to this browser, so a captured response can be posted from anywhere", "SAML-08"));
  } else {
    return refuse(pass("request", LABEL.request, "refused: unsolicited, and this SP accepts only answers to its own requests"));
  }

  // ---- Who it names ----
  let subject = a.nameId;
  if (a.nameIdFirstText !== a.nameId) {
    if (s.fullNameIdText) checks.push(pass("name-id", LABEL.nameId, `"${a.nameId}": a comment split the text, and the SP read all of it`));
    else {
      subject = a.nameIdFirstText;
      checks.push(fail("name-id", LABEL.nameId, `read "${a.nameIdFirstText}", the text before a comment; the signed NameID is "${a.nameId}"`, "SAML-03"));
    }
  } else {
    checks.push(pass("name-id", LABEL.nameId, `"${a.nameId}"`));
  }
  if (!subject) return refuse(pass("name-id", LABEL.nameId, "refused: no NameID"));

  return { accepted: true, subject, assertion: a, response: r, checks };
}

/** The replay cache's verdict, for the caller that keeps the cache. */
export function checkReplay(enabled: boolean, seenBefore: boolean, id: string): Check {
  if (!seenBefore) return pass("replay", LABEL.replay, enabled ? `assertion ${id} is new; remembered until it expires` : `assertion ${id} is new (but the SP keeps no record)`);
  return enabled
    ? pass("replay", LABEL.replay, `refused: assertion ${id} was already used`)
    : fail("replay", LABEL.replay, `assertion ${id} was used before, and accepted again: whoever copied the response signs in`, "SAML-04");
}
