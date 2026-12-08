import { describe, expect, it } from "vitest";
import {
  SAFE_SP,
  assertionXml,
  authnRequestXml,
  checkReplay,
  decodeRedirect,
  encodeRedirect,
  evaluateResponse,
  parseAuthnRequest,
  parseIdpMetadata,
  responseXml,
  rsaKeyPair,
  samlId,
  signAssertion,
  type SpContext,
  type SpSettings,
} from "../src/saml/index";

const IDP = "https://idp.example/saml";
const SP = "https://lab.example/api/saml/metadata";
const ACS = "https://lab.example/api/saml/acs";
const OTHER_SP = "https://other.example/saml";
const now = Date.now();

const idp = await rsaKeyPair();
const forger = await rsaKeyPair();

async function response(o: { nameId?: string; audience?: string; recipient?: string; inResponseTo?: string | null; key?: CryptoKey; keyValue?: CryptoKey; signed?: boolean } = {}) {
  const inResponseTo = o.inResponseTo === null ? undefined : (o.inResponseTo ?? "_req1");
  const a = assertionXml({
    id: samlId(),
    issuer: IDP,
    nameId: o.nameId ?? "alice",
    audience: o.audience ?? SP,
    recipient: o.recipient ?? ACS,
    inResponseTo,
    issueInstant: new Date(now),
    notBefore: new Date(now - 60_000),
    notOnOrAfter: new Date(now + 5 * 60_000),
  });
  const assertion = o.signed === false ? a : await signAssertion(a, o.key ?? idp.privateKey, o.keyValue ?? idp.publicKey);
  return responseXml({ id: samlId(), issuer: IDP, destination: o.recipient ?? ACS, inResponseTo, issueInstant: new Date(now), assertion });
}

const ctx = (over: Partial<SpContext> = {}): SpContext => ({ idpEntityId: IDP, idpKey: idp.publicKey, spEntityId: SP, acsUrl: ACS, now, requestPending: true, ...over });
const sp = (over: Partial<SpSettings>) => ({ ...SAFE_SP, ...over });
const check = (r: { checks: { id: string; status: string; ruleId?: string }[] }, id: string) => r.checks.filter((c) => c.id === id).at(-1);

describe("SAML: the happy path", () => {
  it("accepts a signed response for this SP and names the subject", async () => {
    const r = await evaluateResponse(await response(), ctx());
    expect(r.accepted).toBe(true);
    expect(r.subject).toBe("alice");
    expect(r.checks.filter((c) => c.status !== "pass")).toEqual([]);
  });

  it("refuses a signed assertion whose NameID was edited", async () => {
    const r = await evaluateResponse((await response()).replace(">alice<", ">admin<"), ctx());
    expect(r).toMatchObject({ accepted: false, refusedBy: { id: "signed" } });
  });

  it("refuses a DOCTYPE before parsing (XXE)", async () => {
    const xml = `<!DOCTYPE r [<!ENTITY who SYSTEM "file:///etc/hostname">]>${await response()}`;
    expect(await evaluateResponse(xml, ctx())).toMatchObject({ accepted: false, refusedBy: { id: "doctype", status: "pass" } });
  });
});

describe("SAML: each check, on and off", () => {
  it("an unsigned assertion (SAML-01)", async () => {
    const xml = await response({ nameId: "admin", signed: false });
    expect((await evaluateResponse(xml, ctx())).accepted).toBe(false);
    const r = await evaluateResponse(xml, ctx(), sp({ requireSignature: false }));
    expect(r).toMatchObject({ accepted: true, subject: "admin" });
    expect(check(r, "signed")).toMatchObject({ status: "fail", ruleId: "SAML-01" });
  });

  it("signature wrapping: an unsigned assertion ahead of the signed one (SAML-02)", async () => {
    const original = await response({ nameId: "mallory" });
    const signedAssertion = original.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)![0];
    const evil = signedAssertion.replace(/ID="[^"]+"/, 'ID="_evil"').replace(">mallory<", ">admin<").replace(/<ds:Signature[\s\S]*<\/ds:Signature>/, "");
    const wrapped = original.replace("<saml:Assertion", `${evil}<saml:Assertion`);
    expect(await evaluateResponse(wrapped, ctx())).toMatchObject({ accepted: false, refusedBy: { id: "wrapping" } });
    const r = await evaluateResponse(wrapped, ctx(), sp({ signedElementOnly: false }));
    expect(r).toMatchObject({ accepted: true, subject: "admin" });
    expect(check(r, "wrapping")).toMatchObject({ status: "fail", ruleId: "SAML-02" });
  });

  it("a comment in NameID: the signature still verifies (SAML-03)", async () => {
    const xml = (await response({ nameId: "admin.evil" })).replace(">admin.evil<", ">admin<!---->.evil<");
    expect(await evaluateResponse(xml, ctx())).toMatchObject({ accepted: true, subject: "admin.evil" });
    const r = await evaluateResponse(xml, ctx(), sp({ fullNameIdText: false }));
    expect(r).toMatchObject({ accepted: true, subject: "admin" });
    expect(check(r, "name-id")).toMatchObject({ status: "fail", ruleId: "SAML-03" });
  });

  it("a forger's key carried in the message (SAML-07)", async () => {
    const xml = await response({ nameId: "admin", key: forger.privateKey, keyValue: forger.publicKey });
    expect((await evaluateResponse(xml, ctx())).accepted).toBe(false);
    const r = await evaluateResponse(xml, ctx(), sp({ pinnedKey: false }));
    expect(r).toMatchObject({ accepted: true, subject: "admin" });
    expect(check(r, "key")).toMatchObject({ status: "fail", ruleId: "SAML-07" });
  });

  it("an assertion for another app (SAML-05)", async () => {
    const xml = await response({ audience: OTHER_SP, recipient: "https://other.example/acs" });
    expect(await evaluateResponse(xml, ctx())).toMatchObject({ accepted: false, refusedBy: { id: "audience" } });
    const r = await evaluateResponse(xml, ctx(), sp({ checkAudience: false }));
    expect(check(r, "audience")).toMatchObject({ status: "fail", ruleId: "SAML-05" });
  });

  it("an expired assertion (SAML-06)", async () => {
    const xml = await response();
    const later = ctx({ now: now + 60 * 60_000 });
    expect(await evaluateResponse(xml, later)).toMatchObject({ accepted: false, refusedBy: { id: "time" } });
    const r = await evaluateResponse(xml, later, sp({ checkTime: false }));
    expect(check(r, "time")).toMatchObject({ status: "fail", ruleId: "SAML-06" });
  });

  it("unsolicited responses only when allowed (SAML-08), and never an unknown InResponseTo", async () => {
    const unsolicited = await response({ inResponseTo: null });
    expect(await evaluateResponse(unsolicited, ctx({ requestPending: undefined }))).toMatchObject({ accepted: false, refusedBy: { id: "request" } });
    const r = await evaluateResponse(unsolicited, ctx({ requestPending: undefined }), sp({ allowUnsolicited: true }));
    expect(check(r, "request")).toMatchObject({ status: "warn", ruleId: "SAML-08" });
    expect(await evaluateResponse(await response(), ctx({ requestPending: false }))).toMatchObject({ accepted: false, refusedBy: { id: "request" } });
  });

  it("reports replays (SAML-04)", () => {
    expect(checkReplay(true, true, "_a")).toMatchObject({ status: "pass" });
    expect(checkReplay(false, true, "_a")).toMatchObject({ status: "fail", ruleId: "SAML-04" });
  });
});

describe("SAML: bindings and metadata", () => {
  it("round-trips the redirect binding", async () => {
    const xml = authnRequestXml({ id: "_r", issueInstant: new Date(now), destination: IDP, acsUrl: ACS, issuer: SP });
    const back = await decodeRedirect(await encodeRedirect(xml));
    expect(parseAuthnRequest(back)).toMatchObject({ id: "_r", issuer: SP, acsUrl: ACS });
  });

  it("reads an IdP's metadata", () => {
    const md = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
      MIIB
      AAA=</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${IDP}/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`;
    expect(parseIdpMetadata(md)).toEqual({ entityId: IDP, ssoRedirect: `${IDP}/sso`, certificates: ["MIIBAAA="] });
  });
});
