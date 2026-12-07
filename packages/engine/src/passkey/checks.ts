// Runs each WebAuthn verification step on its own, so the inspector can show
// every check as pass or fail instead of stopping at the first error.

import type { Check } from "../types.ts";
import { concat, looseBase64ToBytes, sha256 } from "../util/bytes.ts";
import {
  type AttestationObject,
  type AuthenticatorData,
  type ClientData,
  type CredentialPublicKey,
  decodeAttestationObject,
  decodeClientDataJSON,
  parseAuthenticatorData,
  rpIdHashMatches,
} from "./decode.ts";
import { ZERO_AAGUID } from "./aaguid.ts";

export interface CeremonyExpectations {
  /** The challenge the server issued, base64url. Omit when it isn't known (pasted data). */
  challenge?: string;
  /** Origins the server accepts, such as https://authscope.localtest.me. */
  origins?: string[];
  rpId?: string;
  userVerification?: "required" | "preferred" | "discouraged";
}

export interface RegistrationInput {
  clientDataJSON: string;
  attestationObject: string;
}

export interface AssertionInput {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string | null;
}

export interface RegistrationResult {
  clientData: ClientData;
  attestation: AttestationObject;
  checks: Check[];
}

export interface AssertionResult {
  clientData: ClientData;
  authData: AuthenticatorData;
  checks: Check[];
  signatureValid?: boolean;
}

export async function checkRegistration(input: RegistrationInput, exp: CeremonyExpectations): Promise<RegistrationResult> {
  const clientData = decodeClientDataJSON(input.clientDataJSON);
  const attestation = decodeAttestationObject(input.attestationObject);
  const checks = await commonChecks("webauthn.create", clientData, attestation.authData, exp);

  const cred = attestation.authData.attestedCredential;
  checks.push(
    cred
      ? { id: "credential", label: "New credential and public key included", status: "pass", detail: `${cred.publicKey.algName} key, ID ${cred.credentialId.slice(0, 16)}…` }
      : { id: "credential", label: "New credential and public key included", status: "fail", detail: "attested credential data flag is not set" },
  );

  const fmt = attestation.fmt || "(none given)";
  const zero = cred?.aaguid === ZERO_AAGUID;
  checks.push({
    id: "attestation",
    label: "Attestation",
    status: "info",
    detail:
      fmt === "none"
        ? `format "none": the authenticator doesn't prove its make${zero ? ", and its AAGUID is all zeros" : ""}. Normal for synced passkeys.`
        : `format "${fmt}"${cred?.authenticatorName ? `, ${cred.authenticatorName}` : ""}`,
    ruleId: fmt === "none" ? "PK-07" : undefined,
  });

  if (attestation.authData.flags.be) {
    checks.push({
      id: "backup",
      label: "Backup eligibility",
      status: "info",
      detail: `synced passkey (backup eligible${attestation.authData.flags.bs ? ", backed up" : ", not yet backed up"})`,
    });
  }
  return { clientData, attestation, checks };
}

export async function checkAssertion(
  input: AssertionInput,
  exp: CeremonyExpectations & { publicKey?: CredentialPublicKey; storedSignCount?: number },
): Promise<AssertionResult> {
  const clientData = decodeClientDataJSON(input.clientDataJSON);
  const authData = parseAuthenticatorData(input.authenticatorData);
  const checks = await commonChecks("webauthn.get", clientData, authData, exp);

  let signatureValid: boolean | undefined;
  if (exp.publicKey) {
    try {
      signatureValid = await verifyAssertionSignature(input, exp.publicKey);
      checks.push({
        id: "signature",
        label: "Signature matches the stored public key",
        status: signatureValid ? "pass" : "fail",
        detail: signatureValid
          ? `${exp.publicKey.algName} signature over the authenticator data and the hash of the client data`
          : "the signature doesn't verify: the signed data was changed, or a different key signed it",
      });
    } catch (e) {
      signatureValid = false;
      checks.push({ id: "signature", label: "Signature matches the stored public key", status: "fail", detail: (e as Error).message });
    }
  } else {
    checks.push({ id: "signature", label: "Signature", status: "skip", detail: "no stored public key to check against" });
  }

  if (exp.storedSignCount !== undefined) {
    const prev = exp.storedSignCount;
    const now = authData.signCount;
    if (now === 0 && prev === 0) {
      checks.push({ id: "counter", label: "Signature counter", status: "info", detail: "stays at 0: this authenticator has no counter (normal for synced passkeys)", ruleId: "PK-05" });
    } else if (now > prev) {
      checks.push({ id: "counter", label: "Signature counter went up", status: "pass", detail: `${prev} → ${now}` });
    } else {
      checks.push({ id: "counter", label: "Signature counter went up", status: "warn", detail: `${prev} → ${now}: a possible cloned authenticator`, ruleId: "PK-05" });
    }
  }
  return { clientData, authData, checks, signatureValid };
}

async function commonChecks(type: string, cd: ClientData, ad: AuthenticatorData, exp: CeremonyExpectations): Promise<Check[]> {
  const checks: Check[] = [];
  checks.push({
    id: "type",
    label: `Client data type is ${type}`,
    status: cd.type === type ? "pass" : "fail",
    detail: cd.type === type ? undefined : `got "${cd.type}"`,
  });

  if (exp.challenge !== undefined) {
    const ok = cd.challenge === exp.challenge;
    checks.push({
      id: "challenge",
      label: "Challenge matches the one the server issued",
      status: ok ? "pass" : "fail",
      detail: ok ? truncate(cd.challenge) : `issued ${truncate(exp.challenge)}, got ${truncate(cd.challenge)}`,
      ruleId: ok ? undefined : "PK-04",
    });
  } else {
    checks.push({ id: "challenge", label: "Challenge", status: "info", detail: `${truncate(cd.challenge)} (no issued challenge to compare)` });
  }

  if (exp.origins?.length) {
    const ok = exp.origins.includes(cd.origin);
    checks.push({
      id: "origin",
      label: "Origin the browser recorded is allowed",
      status: ok ? "pass" : "fail",
      detail: ok ? cd.origin : `recorded ${cd.origin}; allowed: ${exp.origins.join(", ")}`,
      ruleId: ok ? undefined : "PK-03",
    });
  } else {
    checks.push({ id: "origin", label: "Origin", status: "info", detail: cd.origin });
  }

  if (cd.crossOrigin) {
    checks.push({ id: "cross-origin", label: "Not in a cross-origin iframe", status: "warn", detail: `crossOrigin is true${cd.topOrigin ? `, top origin ${cd.topOrigin}` : ""}` });
  }

  if (exp.rpId) {
    const ok = await rpIdHashMatches(exp.rpId, ad.rpIdHash);
    checks.push({
      id: "rp-id",
      label: `RP ID hash matches ${exp.rpId}`,
      status: ok ? "pass" : "fail",
      detail: ok ? undefined : "the authenticator scoped this credential to a different RP ID",
      ruleId: ok ? undefined : "PK-01",
    });
  }

  checks.push({
    id: "user-present",
    label: "User present (UP)",
    status: ad.flags.up ? "pass" : "fail",
    detail: ad.flags.up ? undefined : "no touch or confirmation",
  });

  const wantUv = exp.userVerification ?? "preferred";
  checks.push({
    id: "user-verified",
    label: "User verified (UV)",
    status: ad.flags.uv ? "pass" : wantUv === "required" ? "fail" : "warn",
    detail: ad.flags.uv ? "PIN, biometric or device unlock" : `not verified; the server asked for "${wantUv}"`,
    ruleId: ad.flags.uv ? undefined : "PK-06",
  });
  return checks;
}

export async function verifyAssertionSignature(input: AssertionInput, publicKey: CredentialPublicKey): Promise<boolean> {
  const authData = looseBase64ToBytes(input.authenticatorData);
  const clientHash = await sha256(looseBase64ToBytes(input.clientDataJSON));
  const signed = concat(authData, clientHash);
  const sig = looseBase64ToBytes(input.signature);
  const { importParams, verifyParams, rawSig } = algParams(publicKey, sig);
  const key = await crypto.subtle.importKey("jwk", publicKey.jwk, importParams, false, ["verify"]);
  return crypto.subtle.verify(verifyParams, key, rawSig as BufferSource, signed as BufferSource);
}

function algParams(pk: CredentialPublicKey, sig: Uint8Array) {
  switch (pk.alg) {
    case -7:
      return { importParams: { name: "ECDSA", namedCurve: "P-256" }, verifyParams: { name: "ECDSA", hash: "SHA-256" }, rawSig: derToRaw(sig, 32) };
    case -35:
      return { importParams: { name: "ECDSA", namedCurve: "P-384" }, verifyParams: { name: "ECDSA", hash: "SHA-384" }, rawSig: derToRaw(sig, 48) };
    case -257:
      return { importParams: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verifyParams: { name: "RSASSA-PKCS1-v1_5" }, rawSig: sig };
    case -37:
      return { importParams: { name: "RSA-PSS", hash: "SHA-256" }, verifyParams: { name: "RSA-PSS", saltLength: 32 }, rawSig: sig };
    case -8:
      return { importParams: { name: "Ed25519" }, verifyParams: { name: "Ed25519" }, rawSig: sig };
    default:
      throw new Error(`can't verify ${pk.algName} signatures`);
  }
}

/** WebAuthn ECDSA signatures are ASN.1 DER; WebCrypto wants r||s. */
export function derToRaw(der: Uint8Array, size: number): Uint8Array {
  if (der[0] !== 0x30) throw new Error("ECDSA signature is not DER-encoded");
  let o = 2;
  if (der[1]! & 0x80) o = 2 + (der[1]! & 0x7f);
  const readInt = () => {
    if (der[o] !== 0x02) throw new Error("malformed DER integer");
    const len = der[o + 1]!;
    let v = der.subarray(o + 2, o + 2 + len);
    o += 2 + len;
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  return concat(readInt(), readInt());
}

function truncate(s: string, n = 22): string {
  return s.length > n ? `${s.slice(0, n)}…` : s;
}
