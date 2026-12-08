// Building SAML messages: an AuthnRequest for a service provider, and a
// signed Response for the lab's mock identity provider and the tests.
// Assertions are signed the way most IdPs do it: an enveloped signature,
// exclusive canonicalization, RSA with SHA-256, placed right after Issuer.

import * as xmldsig from "xmldsigjs";
import { NS, child, parseXml, serialize, xmlEscape as x, xmlSetup } from "./xml.ts";

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

/** IDs must start with a letter or underscore (xs:ID). */
export function samlId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return `_${Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("")}`;
}

export function authnRequestXml(r: { id: string; issueInstant: Date; destination: string; acsUrl: string; issuer: string }): string {
  return (
    `<samlp:AuthnRequest xmlns:samlp="${NS.samlp}" xmlns:saml="${NS.saml}" ID="${x(r.id)}" Version="2.0" IssueInstant="${iso(r.issueInstant)}"` +
    ` Destination="${x(r.destination)}" AssertionConsumerServiceURL="${x(r.acsUrl)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">` +
    `<saml:Issuer>${x(r.issuer)}</saml:Issuer>` +
    `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" AllowCreate="true"/>` +
    `</samlp:AuthnRequest>`
  );
}

export interface AssertionInput {
  id: string;
  issuer: string;
  nameId: string;
  audience: string;
  recipient: string;
  inResponseTo?: string;
  issueInstant: Date;
  notBefore: Date;
  notOnOrAfter: Date;
  sessionIndex?: string;
  attributes?: Record<string, string[]>;
}

export function assertionXml(a: AssertionInput): string {
  const attrs = Object.entries(a.attributes ?? {})
    .map(([k, vs]) => `<saml:Attribute Name="${x(k)}">${vs.map((v) => `<saml:AttributeValue>${x(v)}</saml:AttributeValue>`).join("")}</saml:Attribute>`)
    .join("");
  return (
    `<saml:Assertion xmlns:saml="${NS.saml}" ID="${x(a.id)}" Version="2.0" IssueInstant="${iso(a.issueInstant)}">` +
    `<saml:Issuer>${x(a.issuer)}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">${x(a.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData` +
    `${a.inResponseTo ? ` InResponseTo="${x(a.inResponseTo)}"` : ""} NotOnOrAfter="${iso(a.notOnOrAfter)}" Recipient="${x(a.recipient)}"/>` +
    `</saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${iso(a.notBefore)}" NotOnOrAfter="${iso(a.notOnOrAfter)}"><saml:AudienceRestriction><saml:Audience>${x(a.audience)}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${iso(a.issueInstant)}"${a.sessionIndex ? ` SessionIndex="${x(a.sessionIndex)}"` : ""}>` +
    `<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    (attrs ? `<saml:AttributeStatement>${attrs}</saml:AttributeStatement>` : "") +
    `</saml:Assertion>`
  );
}

export function responseXml(r: { id: string; issuer: string; destination: string; inResponseTo?: string; issueInstant: Date; assertion: string }): string {
  return (
    `<samlp:Response xmlns:samlp="${NS.samlp}" xmlns:saml="${NS.saml}" ID="${x(r.id)}" Version="2.0" IssueInstant="${iso(r.issueInstant)}"` +
    ` Destination="${x(r.destination)}"${r.inResponseTo ? ` InResponseTo="${x(r.inResponseTo)}"` : ""}>` +
    `<saml:Issuer>${x(r.issuer)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    r.assertion +
    `</samlp:Response>`
  );
}

/**
 * Signs an assertion: an enveloped signature over its ID, moved to just after
 * Issuer, where the SAML schema puts it. keyValue puts the public key in
 * KeyInfo, as IdPs put their certificate there.
 */
export async function signAssertion(xml: string, privateKey: CryptoKey, keyValue?: CryptoKey): Promise<string> {
  xmlSetup();
  const doc = parseXml(xml);
  const root = doc.documentElement;
  const id = root.getAttribute("ID")!;
  const signed = new xmldsig.SignedXml();
  const sig = await signed.Sign({ name: "RSASSA-PKCS1-v1_5" }, privateKey, doc, {
    keyValue,
    references: [{ uri: `#${id}`, hash: "SHA-256", transforms: ["enveloped", "exc-c14n"] }],
    canonicalization: "exc-c14n",
  });
  const sigEl = sig.GetXml()!;
  const issuer = child(root, NS.saml, "Issuer");
  root.insertBefore(sigEl, issuer ? issuer.nextSibling : root.firstChild);
  return serialize(root);
}

export async function rsaKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, [
    "sign",
    "verify",
  ]);
}
