// ID token checks, each reported on its own. Spec: OpenID Connect Core 1.0 §3.1.3.7
// https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation

import { compactVerify, createLocalJWKSet, decodeJwt, decodeProtectedHeader, type JSONWebKeySet, type JWTPayload, type ProtectedHeaderParameters } from "jose";
import type { Check } from "../types.js";

export interface DecodedJwt {
  header: ProtectedHeaderParameters;
  payload: JWTPayload & Record<string, unknown>;
  signature: string;
}

export function decodeJwtParts(token: string): DecodedJwt {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error(`a JWT has 3 parts separated by dots; this has ${parts.length}`);
  return {
    header: decodeProtectedHeader(token),
    payload: decodeJwt(token) as DecodedJwt["payload"],
    signature: parts[2]!,
  };
}

export function looksLikeJwt(s: string): boolean {
  return /^eyJ[\w-]*\.eyJ[\w-]*\.[\w-]*$/.test(s.trim());
}

export interface IdTokenExpectations {
  issuer?: string;
  clientId?: string;
  nonce?: string;
  jwks?: JSONWebKeySet;
  /** Seconds since epoch; defaults to now. */
  now?: number;
  clockToleranceSeconds?: number;
  allowedAlgs?: string[];
}

const DEFAULT_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519"];

export async function checkIdToken(token: string, exp: IdTokenExpectations): Promise<{ decoded: DecodedJwt; checks: Check[] }> {
  const decoded = decodeJwtParts(token);
  const { header, payload } = decoded;
  const checks: Check[] = [];
  const now = exp.now ?? Math.floor(Date.now() / 1000);
  const skew = exp.clockToleranceSeconds ?? 60;
  const algs = exp.allowedAlgs ?? DEFAULT_ALGS;

  const alg = String(header.alg ?? "");
  if (alg === "none") {
    checks.push({ id: "alg", label: "Signed with an expected algorithm", status: "fail", detail: 'alg is "none": the token is unsigned', ruleId: "OIDC-11" });
  } else if (alg.startsWith("HS")) {
    checks.push({ id: "alg", label: "Signed with an expected algorithm", status: "warn", detail: `${alg} uses a shared secret; an asymmetric algorithm such as RS256 was expected`, ruleId: "OIDC-11" });
  } else {
    checks.push({ id: "alg", label: "Signed with an expected algorithm", status: algs.includes(alg) ? "pass" : "fail", detail: alg, ruleId: algs.includes(alg) ? undefined : "OIDC-11" });
  }

  if (exp.jwks) {
    const kid = header.kid;
    const keys = exp.jwks.keys ?? [];
    const match = kid ? keys.find((k) => k.kid === kid) : undefined;
    if (kid && !match) {
      checks.push({
        id: "kid",
        label: "Signing key (kid) is in the JWKS",
        status: "fail",
        detail: `kid ${kid} isn't among ${keys.length} published key(s): ${keys.map((k) => k.kid).join(", ") || "none"}`,
        ruleId: "OIDC-05",
      });
    } else {
      checks.push({ id: "kid", label: "Signing key (kid) is in the JWKS", status: "pass", detail: kid ?? "no kid; tried every key" });
    }
    try {
      await compactVerify(token, createLocalJWKSet(exp.jwks), { algorithms: algs });
      checks.push({ id: "signature", label: "Signature verifies against the JWKS", status: "pass" });
    } catch (e) {
      checks.push({ id: "signature", label: "Signature verifies against the JWKS", status: "fail", detail: describeJoseError(e), ruleId: kid && !match ? "OIDC-05" : undefined });
    }
  } else {
    checks.push({ id: "signature", label: "Signature", status: "skip", detail: "no JWKS to check against" });
  }

  if (exp.issuer !== undefined) {
    const iss = String(payload.iss ?? "");
    const ok = iss === exp.issuer;
    checks.push({ id: "iss", label: "Issuer (iss) matches", status: ok ? "pass" : "fail", detail: ok ? iss : `expected ${exp.issuer}, got ${iss || "(none)"}${issuerHint(exp.issuer, iss)}`, ruleId: ok ? undefined : "OIDC-06" });
  }

  if (exp.clientId !== undefined) {
    const aud = payload.aud;
    const auds = Array.isArray(aud) ? aud : aud ? [aud] : [];
    const ok = auds.includes(exp.clientId);
    checks.push({ id: "aud", label: "Audience (aud) includes this client", status: ok ? "pass" : "fail", detail: ok ? auds.join(", ") : `expected ${exp.clientId}, got ${auds.join(", ") || "(none)"}`, ruleId: ok ? undefined : "OIDC-07" });
    if (auds.length > 1) {
      const azpOk = payload.azp === exp.clientId;
      checks.push({ id: "azp", label: "Authorized party (azp) is this client", status: azpOk ? "pass" : "fail", detail: String(payload.azp ?? "(none)") });
    }
  }

  if (typeof payload.exp === "number") {
    const left = payload.exp - now;
    checks.push({
      id: "exp",
      label: "Not expired (exp)",
      status: left + skew >= 0 ? "pass" : "fail",
      detail: left >= 0 ? `expires in ${formatDuration(left)}` : `expired ${formatDuration(-left)} ago`,
    });
    if (typeof payload.iat === "number" && payload.exp - payload.iat > 3600) {
      checks.push({ id: "lifetime", label: "Short lifetime", status: "warn", detail: `valid for ${formatDuration(payload.exp - payload.iat)}`, ruleId: "OIDC-11" });
    }
  } else {
    checks.push({ id: "exp", label: "Not expired (exp)", status: "fail", detail: "no exp claim" });
  }

  if (typeof payload.iat === "number" && payload.iat - now > skew) {
    checks.push({ id: "iat", label: "Issued in the past (iat)", status: "fail", detail: `issued ${formatDuration(payload.iat - now)} in the future: check clock sync` });
  }
  if (typeof payload.nbf === "number" && payload.nbf - now > skew) {
    checks.push({ id: "nbf", label: "Already valid (nbf)", status: "fail", detail: `not valid for another ${formatDuration(payload.nbf - now)}` });
  }

  if (exp.nonce !== undefined) {
    const ok = payload.nonce === exp.nonce;
    checks.push({ id: "nonce", label: "Nonce matches the sign-in request", status: ok ? "pass" : "fail", detail: ok ? undefined : `sent ${exp.nonce}, got ${String(payload.nonce ?? "(none)")}` });
  }
  return { decoded, checks };
}

function issuerHint(expected: string, actual: string): string {
  if (!actual) return "";
  if (expected.replace(/\/$/, "") === actual.replace(/\/$/, "")) return " (differs only by a trailing slash)";
  if (/sts\.windows\.net/.test(actual) && /login\.microsoftonline\.com/.test(expected)) return " (an Entra v1 token; the app expects v2)";
  if (/login\.microsoftonline\.com/.test(actual) && /sts\.windows\.net/.test(expected)) return " (an Entra v2 token; the app expects v1)";
  return "";
}

function describeJoseError(e: unknown): string {
  const code = (e as { code?: string }).code;
  if (code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED") return "signature doesn't match: the token was changed after signing, or signed by another key";
  if (code === "ERR_JWKS_NO_MATCHING_KEY") return "no key in the JWKS matches this token's kid and alg";
  if (code === "ERR_JOSE_ALG_NOT_ALLOWED") return "algorithm not allowed";
  return (e as Error).message;
}

export function formatDuration(seconds: number): string {
  const s = Math.round(Math.abs(seconds));
  if (s < 90) return `${s}s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} days`;
}
