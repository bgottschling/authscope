import { describe, expect, it } from "vitest";
import { checkAssertion, checkRegistration, decodeAttestationObject, derToRaw, parseAuthenticatorData } from "../src/passkey/index";
import { base64UrlToBytes, bytesToBase64Url, fromUtf8, utf8 } from "../src/util/bytes";
import { SoftAuthenticator, randomChallenge, rawToDer } from "../src/testing/softauthn";

const RP = { rpId: "authscope.localtest.me", origin: "https://authscope.localtest.me" };
const ICLOUD = new Uint8Array([0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd]);

const status = (checks: { id: string; status: string }[], id: string) => checks.find((c) => c.id === id)?.status;

async function registered(opts: Partial<ConstructorParameters<typeof SoftAuthenticator>[0]> = {}) {
  const auth = await new SoftAuthenticator({ ...RP, ...opts }).init();
  const challenge = randomChallenge();
  const reg = await auth.register(challenge);
  const result = await checkRegistration(reg, { challenge, origins: [RP.origin], rpId: RP.rpId });
  return { auth, reg, result, challenge };
}

describe("registration", () => {
  it("decodes the attestation object and passes every check", async () => {
    const { result } = await registered({ aaguid: ICLOUD, backupEligible: true });
    const cred = result.attestation.authData.attestedCredential!;
    expect(result.attestation.fmt).toBe("none");
    expect(cred.publicKey.algName).toBe("ES256");
    expect(cred.publicKey.jwk).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(cred.authenticatorName).toBe("iCloud Keychain");
    expect(result.attestation.authData.flags).toMatchObject({ up: true, uv: true, be: true, bs: true, at: true });
    expect(result.checks.filter((c) => c.status === "fail")).toEqual([]);
  });

  it("flags a replayed response whose challenge was already used", async () => {
    const { reg } = await registered();
    const result = await checkRegistration(reg, { challenge: randomChallenge(), origins: [RP.origin], rpId: RP.rpId });
    expect(status(result.checks, "challenge")).toBe("fail");
    expect(result.checks.find((c) => c.id === "challenge")?.ruleId).toBe("PK-04");
  });
});

describe("sign-in", () => {
  it("verifies a good assertion", async () => {
    const { auth, result } = await registered();
    const challenge = randomChallenge();
    const a = await auth.assert(challenge);
    const r = await checkAssertion(a, { challenge, origins: [RP.origin], rpId: RP.rpId, publicKey: result.attestation.authData.attestedCredential!.publicKey, storedSignCount: 0 });
    expect(r.signatureValid).toBe(true);
    expect(r.checks.filter((c) => c.status === "fail")).toEqual([]);
    expect(status(r.checks, "counter")).toBe("info");
  });

  it("phishing: a look-alike origin fails the origin check", async () => {
    const { auth, result } = await registered();
    const challenge = randomChallenge();
    const a = await auth.assert(challenge, { origin: "https://authscope-login.localtest.me" });
    const r = await checkAssertion(a, { challenge, origins: [RP.origin], rpId: RP.rpId, publicKey: result.attestation.authData.attestedCredential!.publicKey });
    expect(status(r.checks, "origin")).toBe("fail");
    expect(status(r.checks, "signature")).toBe("pass");
  });

  it("phishing relay: rewriting the origin to the real one breaks the signature", async () => {
    const { auth, result } = await registered();
    const challenge = randomChallenge();
    const a = await auth.assert(challenge, { origin: "https://authscope-login.localtest.me" });
    const cd = JSON.parse(fromUtf8(base64UrlToBytes(a.clientDataJSON)));
    cd.origin = RP.origin;
    const forged = { ...a, clientDataJSON: bytesToBase64Url(utf8(JSON.stringify(cd))) };
    const r = await checkAssertion(forged, { challenge, origins: [RP.origin], rpId: RP.rpId, publicKey: result.attestation.authData.attestedCredential!.publicKey });
    expect(status(r.checks, "origin")).toBe("pass");
    expect(status(r.checks, "signature")).toBe("fail");
    expect(r.signatureValid).toBe(false);
  });

  it("fails the RP ID check for a credential scoped elsewhere", async () => {
    const { auth, result } = await registered();
    const challenge = randomChallenge();
    const a = await auth.assert(challenge, { rpId: "evil.example" });
    const r = await checkAssertion(a, { challenge, origins: [RP.origin], rpId: RP.rpId, publicKey: result.attestation.authData.attestedCredential!.publicKey });
    expect(status(r.checks, "rp-id")).toBe("fail");
  });

  it("warns when a counter goes backwards", async () => {
    const { auth, result } = await registered({ counter: 5 });
    const challenge = randomChallenge();
    const a = await auth.assert(challenge);
    const r = await checkAssertion(a, { challenge, origins: [RP.origin], rpId: RP.rpId, publicKey: result.attestation.authData.attestedCredential!.publicKey, storedSignCount: 10 });
    expect(status(r.checks, "counter")).toBe("warn");
  });

  it("fails user verification when the server requires it", async () => {
    const { auth, result } = await registered({ uv: false });
    const challenge = randomChallenge();
    const a = await auth.assert(challenge);
    const r = await checkAssertion(a, { challenge, origins: [RP.origin], rpId: RP.rpId, userVerification: "required", publicKey: result.attestation.authData.attestedCredential!.publicKey });
    expect(status(r.checks, "user-verified")).toBe("fail");
  });
});

describe("decoders", () => {
  it("round-trips DER and raw ECDSA signatures", () => {
    const raw = crypto.getRandomValues(new Uint8Array(64));
    raw[0] = 0x80; // forces a leading zero byte in DER
    raw[32] = 0x00;
    raw[33] = 0x01;
    expect(derToRaw(rawToDer(raw), 32)).toEqual(raw);
  });

  it("rejects truncated authenticator data", () => {
    expect(() => parseAuthenticatorData(new Uint8Array(10))).toThrow(/37/);
  });

  it("accepts standard base64 as well as base64url", async () => {
    const { reg } = await registered();
    const std = btoa(String.fromCharCode(...base64UrlToBytes(reg.attestationObject)));
    expect(decodeAttestationObject(std).fmt).toBe("none");
  });
});

describe("software authenticator output", () => {
  it("uses plain CBOR byte strings, as real authenticators do (no tag 64)", async () => {
    const { reg } = await registered();
    const bytes = base64UrlToBytes(reg.attestationObject);
    // 0xd8 0x40 would start a tag-64 typed array.
    const hasTag64 = bytes.some((b, i) => b === 0xd8 && bytes[i + 1] === 0x40);
    expect(hasTag64).toBe(false);
  });
});
