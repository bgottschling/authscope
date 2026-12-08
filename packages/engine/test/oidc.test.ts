import { SignJWT, exportJWK, generateKeyPair, type JSONWebKeySet } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { checkAccountClaims, checkAuthorizeRequest, checkIdToken, checkPkcePair, parseAuthorizeUrl, pkceChallengeFor } from "../src/oidc/index";

const ISSUER = "https://idp.authscope.localtest.me/realms/authscope";
const CLIENT = "authscope-lab";
let jwks: JSONWebKeySet;
let privateKey: CryptoKey;

beforeAll(async () => {
  const kp = await generateKeyPair("RS256", { extractable: true });
  privateKey = kp.privateKey as CryptoKey;
  jwks = { keys: [{ ...(await exportJWK(kp.publicKey)), kid: "key-1", alg: "RS256", use: "sig" }] };
});

async function idToken(claims: Record<string, unknown> = {}, opts: { kid?: string; exp?: string | number } = {}) {
  return new SignJWT({ nonce: "n-123", ...claims })
    .setProtectedHeader({ alg: "RS256", kid: opts.kid ?? "key-1" })
    .setIssuer(ISSUER)
    .setAudience(CLIENT)
    .setSubject("user-1")
    .setIssuedAt()
    .setExpirationTime(opts.exp ?? "5m")
    .sign(privateKey);
}

const status = (checks: { id: string; status: string }[], id: string) => checks.find((c) => c.id === id)?.status;

describe("ID token checks", () => {
  it("passes a good token", async () => {
    const { checks } = await checkIdToken(await idToken(), { issuer: ISSUER, clientId: CLIENT, nonce: "n-123", jwks });
    expect(checks.filter((c) => c.status === "fail" || c.status === "warn")).toEqual([]);
  });

  it("fails the signature when a claim is edited", async () => {
    const [h, p, s] = (await idToken()).split(".");
    const payload = JSON.parse(atob(p!.replace(/-/g, "+").replace(/_/g, "/")));
    payload.sub = "admin";
    const forged = [h, btoa(JSON.stringify(payload)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"), s].join(".");
    const { checks, decoded } = await checkIdToken(forged, { issuer: ISSUER, clientId: CLIENT, jwks });
    expect(decoded.payload.sub).toBe("admin");
    expect(status(checks, "signature")).toBe("fail");
  });

  it("names a rotated key", async () => {
    const { checks } = await checkIdToken(await idToken({}, { kid: "key-2" }), { jwks });
    const kid = checks.find((c) => c.id === "kid");
    expect(kid?.status).toBe("fail");
    expect(kid?.ruleId).toBe("OIDC-05");
  });

  it("explains an issuer that differs by a trailing slash", async () => {
    const { checks } = await checkIdToken(await idToken(), { issuer: `${ISSUER}/`, jwks });
    expect(checks.find((c) => c.id === "iss")?.detail).toMatch(/trailing slash/);
  });

  it("fails an expired token and a wrong nonce", async () => {
    const past = Math.floor(Date.now() / 1000) - 3600;
    const { checks } = await checkIdToken(await idToken({}, { exp: past }), { nonce: "other", jwks });
    expect(status(checks, "exp")).toBe("fail");
    expect(status(checks, "nonce")).toBe("fail");
  });

  it("fails alg none", async () => {
    const unsigned = `${btoa(JSON.stringify({ alg: "none" })).replace(/=+$/, "")}.${btoa(JSON.stringify({ iss: ISSUER })).replace(/=+$/, "")}.`;
    const { checks } = await checkIdToken(unsigned, {});
    expect(status(checks, "alg")).toBe("fail");
  });
});

describe("authorization request checks", () => {
  it("passes a code flow with PKCE S256, state and nonce", () => {
    const req = parseAuthorizeUrl(`${ISSUER}/protocol/openid-connect/auth?response_type=code&client_id=${CLIENT}&scope=openid&state=s&nonce=n&code_challenge=abc&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fauthscope.localtest.me%2Fapi%2Foidc%2Fcallback`);
    const checks = checkAuthorizeRequest(req, { registeredRedirectUris: ["https://authscope.localtest.me/api/oidc/callback"] });
    expect(checks.every((c) => c.status === "pass")).toBe(true);
  });

  it("flags missing PKCE, the implicit flow and near-miss redirect URIs", () => {
    const req = parseAuthorizeUrl(`https://idp/auth?response_type=token&scope=openid&redirect_uri=http%3A%2F%2Fapp.example%2Fcb%2F`);
    const checks = checkAuthorizeRequest(req, { registeredRedirectUris: ["https://app.example/cb/"] });
    expect(status(checks, "pkce")).toBe("fail");
    expect(status(checks, "response-type")).toBe("fail");
    expect(checks.find((c) => c.id === "redirect-uri")?.detail).toMatch(/http vs https/);
  });

  it("checks a PKCE verifier against its challenge (RFC 7636 appendix B)", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expect(await pkceChallengeFor(verifier)).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect((await checkPkcePair(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")).status).toBe("pass");
    expect((await checkPkcePair(undefined, "x")).status).toBe("fail");
  });
});

describe("account claims", () => {
  const base = { iss: ISSUER, sub: "user-1" };

  it("keys the account on iss + sub", () => {
    expect(status(checkAccountClaims(base), "account-key")).toBe("pass");
    expect(status(checkAccountClaims({ iss: ISSUER }), "account-key")).toBe("fail");
  });

  it("trusts an email only when the IdP verified it (OIDC-12)", () => {
    expect(status(checkAccountClaims({ ...base, email: "a@example.com", email_verified: true }), "email-verified")).toBe("pass");
    expect(status(checkAccountClaims({ ...base, email: "a@example.com", email_verified: false }), "email-verified")).toBe("warn");
    const linking = checkAccountClaims({ ...base, email: "a@example.com" }, { linksByEmail: true });
    expect(linking.find((c) => c.id === "email-verified")).toMatchObject({ status: "fail", ruleId: "OIDC-12" });
  });

  it("skips the email check when there's no email claim", () => {
    expect(status(checkAccountClaims(base), "email-verified")).toBe("skip");
  });
});
