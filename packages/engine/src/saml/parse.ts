// Reading SAML messages into plain values, keeping the elements so the
// checks can ask which element a signature actually covers.

import { NS, child, children, descendants, parseXml } from "./xml.ts";

export interface ParsedAssertion {
  element: Element;
  id: string;
  issuer?: string;
  /** All of NameID's text, the way a careful SP reads it. */
  nameId: string;
  /** Only NameID's first text node: what a careless SP reads when a comment splits the text. */
  nameIdFirstText: string;
  recipient?: string;
  confirmationNotOnOrAfter?: number;
  confirmationInResponseTo?: string;
  notBefore?: number;
  notOnOrAfter?: number;
  audiences: string[];
  sessionIndex?: string;
  attributes: Record<string, string[]>;
  /** A ds:Signature that is a direct child of this assertion. */
  signature?: Element;
}

export interface ParsedResponse {
  doc: Document;
  element: Element;
  id: string;
  issuer?: string;
  destination?: string;
  inResponseTo?: string;
  statusCode?: string;
  /** Every Assertion element anywhere in the message, in document order. */
  assertions: ParsedAssertion[];
  /** A ds:Signature that is a direct child of Response. */
  signature?: Element;
}

const time = (v: string | null | undefined) => (v ? Date.parse(v) : undefined);
const text = (el?: Element) => el?.textContent?.trim() || undefined;

function firstText(el?: Element): string {
  for (let n = el?.firstChild; n; n = n.nextSibling) if (n.nodeType === 3 || n.nodeType === 4) return n.nodeValue ?? "";
  return "";
}

export function parseAssertion(a: Element): ParsedAssertion {
  const subject = child(a, NS.saml, "Subject");
  const nameIdEl = child(subject, NS.saml, "NameID");
  const scd = child(child(subject, NS.saml, "SubjectConfirmation"), NS.saml, "SubjectConfirmationData");
  const conditions = child(a, NS.saml, "Conditions");
  const audiences = children(conditions, NS.saml, "AudienceRestriction").flatMap((r) => children(r, NS.saml, "Audience").map((e) => e.textContent?.trim() ?? ""));
  const attributes: Record<string, string[]> = {};
  for (const st of children(a, NS.saml, "AttributeStatement")) {
    for (const at of children(st, NS.saml, "Attribute")) {
      attributes[at.getAttribute("Name") ?? ""] = children(at, NS.saml, "AttributeValue").map((v) => v.textContent ?? "");
    }
  }
  return {
    element: a,
    id: a.getAttribute("ID") ?? "",
    issuer: text(child(a, NS.saml, "Issuer")),
    nameId: (nameIdEl?.textContent ?? "").trim(),
    nameIdFirstText: firstText(nameIdEl).trim(),
    recipient: scd?.getAttribute("Recipient") ?? undefined,
    confirmationNotOnOrAfter: time(scd?.getAttribute("NotOnOrAfter")),
    confirmationInResponseTo: scd?.getAttribute("InResponseTo") ?? undefined,
    notBefore: time(conditions?.getAttribute("NotBefore")),
    notOnOrAfter: time(conditions?.getAttribute("NotOnOrAfter")),
    audiences,
    sessionIndex: child(a, NS.saml, "AuthnStatement")?.getAttribute("SessionIndex") ?? undefined,
    attributes,
    signature: child(a, NS.ds, "Signature"),
  };
}

export function parseResponse(xml: string): ParsedResponse {
  const doc = parseXml(xml);
  const el = doc.documentElement;
  if (el.namespaceURI !== NS.samlp || el.localName !== "Response") throw new Error(`not a SAML Response: <${el.nodeName}>`);
  return {
    doc,
    element: el,
    id: el.getAttribute("ID") ?? "",
    issuer: text(child(el, NS.saml, "Issuer")),
    destination: el.getAttribute("Destination") ?? undefined,
    inResponseTo: el.getAttribute("InResponseTo") ?? undefined,
    statusCode: child(child(el, NS.samlp, "Status"), NS.samlp, "StatusCode")?.getAttribute("Value") ?? undefined,
    assertions: descendants(doc, NS.saml, "Assertion").map(parseAssertion),
    signature: child(el, NS.ds, "Signature"),
  };
}

export function parseAuthnRequest(xml: string): { id: string; issuer?: string; acsUrl?: string; destination?: string } {
  const el = parseXml(xml).documentElement;
  if (el.namespaceURI !== NS.samlp || el.localName !== "AuthnRequest") throw new Error(`not an AuthnRequest: <${el.nodeName}>`);
  return {
    id: el.getAttribute("ID") ?? "",
    issuer: text(child(el, NS.saml, "Issuer")),
    acsUrl: el.getAttribute("AssertionConsumerServiceURL") ?? undefined,
    destination: el.getAttribute("Destination") ?? undefined,
  };
}

/** An IdP's metadata: its entity ID, its redirect SSO endpoint, and its signing certificates (base64 DER). */
export function parseIdpMetadata(xml: string): { entityId: string; ssoRedirect?: string; certificates: string[] } {
  const doc = parseXml(xml);
  const entity = doc.documentElement.localName === "EntityDescriptor" ? doc.documentElement : descendants(doc, NS.md, "EntityDescriptor")[0];
  const idp = descendants(entity!, NS.md, "IDPSSODescriptor")[0];
  const certificates = descendants(idp!, NS.md, "KeyDescriptor")
    .filter((k) => !k.getAttribute("use") || k.getAttribute("use") === "signing")
    .flatMap((k) => descendants(k, NS.ds, "X509Certificate").map((c) => (c.textContent ?? "").replace(/\s+/g, "")));
  const sso = descendants(idp!, NS.md, "SingleSignOnService").find((s) => s.getAttribute("Binding") === "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect");
  return { entityId: entity!.getAttribute("entityID") ?? "", ssoRedirect: sso?.getAttribute("Location") ?? undefined, certificates };
}
