// A mock identity verifier. It never sees an ID document or a face: it only
// issues the claim a real verifier would, so the lab can show "verify once,
// bind to a key". The claim names a passkey's public key through cnf.jkt
// (RFC 7800 confirmation, with an RFC 7638 JWK thumbprint).

import { SignJWT, calculateJwkThumbprint, exportJWK, generateKeyPair, jwtVerify, type JWK, type CryptoKey } from "jose";
import { config } from "./config";

interface VerifierKeys {
  privateKey: CryptoKey;
  publicJwk: JWK;
}

const g = globalThis as unknown as { __authscopeVerifier?: Promise<VerifierKeys> };

function keys(): Promise<VerifierKeys> {
  return (g.__authscopeVerifier ??= (async () => {
    const kp = await generateKeyPair("ES256");
    const publicJwk = { ...(await exportJWK(kp.publicKey)), kid: "mock-verifier-1", alg: "ES256", use: "sig" };
    return { privateKey: kp.privateKey, publicJwk };
  })());
}

export const verifierIssuer = () => `${config.publicUrl}/verifier`;

export async function verifierJwks() {
  return { keys: [(await keys()).publicJwk] };
}

export async function thumbprint(jwk: JsonWebKey): Promise<string> {
  return calculateJwkThumbprint(jwk as JWK, "sha256");
}

export async function issueVerifiedClaim(subject: string, boundJwk: JsonWebKey): Promise<{ token: string; jkt: string }> {
  const { privateKey, publicJwk } = await keys();
  const jkt = await thumbprint(boundJwk);
  const token = await new SignJWT({ ial: "IAL2", verification: { method: "mock", note: "simulated; no ID document or biometric was checked" }, cnf: { jkt } })
    .setProtectedHeader({ alg: "ES256", kid: publicJwk.kid!, typ: "verified-claim+jwt" })
    .setIssuer(verifierIssuer())
    .setSubject(subject)
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(privateKey);
  return { token, jkt };
}

export async function checkVerifiedClaim(token: string, subject: string, usedKey: JsonWebKey) {
  const { publicJwk } = await keys();
  const result = { signature: false, subject: false, bound: false, jkt: "", usedJkt: "" };
  try {
    const { payload } = await jwtVerify(token, publicJwk as JWK, { issuer: verifierIssuer(), algorithms: ["ES256"] });
    result.signature = true;
    result.subject = payload.sub === subject;
    result.jkt = String((payload.cnf as { jkt?: string } | undefined)?.jkt ?? "");
  } catch {
    return result;
  }
  result.usedJkt = await thumbprint(usedKey);
  result.bound = result.jkt !== "" && result.jkt === result.usedJkt;
  return result;
}
