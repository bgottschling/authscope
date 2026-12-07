// Decoders for WebAuthn data: client data, authenticator data, attestation
// objects and COSE public keys. Spec: https://www.w3.org/TR/webauthn-3/

import { Decoder } from "cbor-x";
import { base64UrlToBytes, bytesToBase64Url, fromUtf8, looseBase64ToBytes, sha256, toHex, equalBytes, utf8 } from "../util/bytes.js";
import { describeAaguid } from "./aaguid.js";

const cbor = new Decoder({ mapsAsObjects: false, useRecords: false } as ConstructorParameters<typeof Decoder>[0]);

export interface ClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
  topOrigin?: string;
  /** The exact JSON the browser produced. Its SHA-256 is part of what gets signed. */
  json: string;
}

export function decodeClientDataJSON(value: string | Uint8Array): ClientData {
  const bytes = typeof value === "string" ? looseBase64ToBytes(value) : value;
  const json = fromUtf8(bytes);
  const parsed = JSON.parse(json) as Partial<ClientData>;
  return {
    type: String(parsed.type ?? ""),
    challenge: String(parsed.challenge ?? ""),
    origin: String(parsed.origin ?? ""),
    crossOrigin: parsed.crossOrigin,
    topOrigin: parsed.topOrigin,
    json,
  };
}

export interface AuthenticatorFlags {
  /** User present: someone touched or confirmed. */
  up: boolean;
  /** User verified: PIN, biometric or device unlock. */
  uv: boolean;
  /** Backup eligible: the credential can sync (a "synced passkey"). */
  be: boolean;
  /** Backup state: it is backed up right now. */
  bs: boolean;
  /** Attested credential data follows (registration). */
  at: boolean;
  /** Extension data follows. */
  ed: boolean;
  byte: number;
}

export interface CredentialPublicKey {
  alg: number;
  algName: string;
  jwk: JsonWebKey;
}

export interface AttestedCredential {
  aaguid: string;
  authenticatorName?: string;
  credentialId: string;
  publicKey: CredentialPublicKey;
}

export interface AuthenticatorData {
  rpIdHash: string;
  flags: AuthenticatorFlags;
  signCount: number;
  attestedCredential?: AttestedCredential;
  extensions?: unknown;
  bytes: Uint8Array;
}

export function parseFlags(byte: number): AuthenticatorFlags {
  return {
    up: (byte & 0x01) !== 0,
    uv: (byte & 0x04) !== 0,
    be: (byte & 0x08) !== 0,
    bs: (byte & 0x10) !== 0,
    at: (byte & 0x40) !== 0,
    ed: (byte & 0x80) !== 0,
    byte,
  };
}

export function parseAuthenticatorData(value: string | Uint8Array): AuthenticatorData {
  const bytes = typeof value === "string" ? looseBase64ToBytes(value) : value;
  if (bytes.length < 37) throw new Error(`authenticator data is ${bytes.length} bytes; at least 37 expected`);
  const flags = parseFlags(bytes[32]!);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const signCount = view.getUint32(33, false);
  const out: AuthenticatorData = { rpIdHash: toHex(bytes.subarray(0, 32)), flags, signCount, bytes };

  let rest = bytes.subarray(37);
  if (flags.at) {
    if (rest.length < 18) throw new Error("attested credential data is truncated");
    const aaguid = formatAaguid(rest.subarray(0, 16));
    const idLen = (rest[16]! << 8) | rest[17]!;
    const credentialId = rest.subarray(18, 18 + idLen);
    rest = rest.subarray(18 + idLen);
    const items: unknown[] = [];
    cbor.decodeMultiple(rest, (v: unknown) => {
      items.push(v);
    });
    const coseKey = items[0];
    if (!(coseKey instanceof Map)) throw new Error("credential public key is not a COSE map");
    out.attestedCredential = {
      aaguid,
      authenticatorName: describeAaguid(aaguid),
      credentialId: bytesToBase64Url(credentialId),
      publicKey: coseToJwk(coseKey),
    };
    if (flags.ed) out.extensions = mapToObject(items[1]);
  } else if (flags.ed && rest.length > 0) {
    out.extensions = mapToObject(cbor.decode(rest));
  }
  return out;
}

export interface AttestationObject {
  fmt: string;
  attStmt: Record<string, unknown>;
  authData: AuthenticatorData;
}

export function decodeAttestationObject(value: string | Uint8Array): AttestationObject {
  const bytes = typeof value === "string" ? looseBase64ToBytes(value) : value;
  const decoded = cbor.decode(bytes) as Map<string, unknown>;
  if (!(decoded instanceof Map)) throw new Error("attestation object is not a CBOR map");
  const authData = decoded.get("authData");
  if (!(authData instanceof Uint8Array)) throw new Error("attestation object has no authData");
  return {
    fmt: String(decoded.get("fmt") ?? ""),
    attStmt: (mapToObject(decoded.get("attStmt")) ?? {}) as Record<string, unknown>,
    authData: parseAuthenticatorData(authData),
  };
}

const ALG_NAMES: Record<number, string> = { [-7]: "ES256", [-35]: "ES384", [-36]: "ES512", [-8]: "EdDSA", [-257]: "RS256", [-37]: "PS256" };
const EC_CURVES: Record<number, string> = { 1: "P-256", 2: "P-384", 3: "P-521" };

export function coseToJwk(key: Map<number, unknown>): CredentialPublicKey {
  const kty = key.get(1);
  const alg = Number(key.get(3));
  const b = (label: number) => {
    const v = key.get(label);
    if (!(v instanceof Uint8Array)) throw new Error(`COSE key parameter ${label} is missing`);
    return bytesToBase64Url(v);
  };
  let jwk: JsonWebKey;
  if (kty === 2) {
    const crv = EC_CURVES[Number(key.get(-1))];
    if (!crv) throw new Error(`unsupported EC curve ${String(key.get(-1))}`);
    jwk = { kty: "EC", crv, x: b(-2), y: b(-3) };
  } else if (kty === 3) {
    jwk = { kty: "RSA", n: b(-1), e: b(-2) };
  } else if (kty === 1) {
    if (Number(key.get(-1)) !== 6) throw new Error("only Ed25519 OKP keys are supported");
    jwk = { kty: "OKP", crv: "Ed25519", x: b(-2) };
  } else {
    throw new Error(`unsupported COSE key type ${String(kty)}`);
  }
  return { alg, algName: ALG_NAMES[alg] ?? `COSE ${alg}`, jwk };
}

export async function rpIdHashFor(rpId: string): Promise<string> {
  return toHex(await sha256(utf8(rpId)));
}

export async function rpIdHashMatches(rpId: string, rpIdHashHex: string): Promise<boolean> {
  const expected = await sha256(utf8(rpId));
  return equalBytes(expected, hexToBytes(rpIdHashHex));
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function formatAaguid(b: Uint8Array): string {
  const h = toHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function mapToObject(v: unknown): unknown {
  if (v instanceof Map) {
    const o: Record<string, unknown> = {};
    for (const [k, val] of v) o[String(k)] = mapToObject(val);
    return o;
  }
  if (v instanceof Uint8Array) return bytesToBase64Url(v);
  if (Array.isArray(v)) return v.map(mapToObject);
  return v;
}

export { base64UrlToBytes };
