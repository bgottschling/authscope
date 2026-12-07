// A software authenticator for tests: makes real ES256 registrations and
// assertions, byte for byte the way a browser and authenticator would.

import { Encoder } from "cbor-x";
import { base64UrlToBytes, bytesToBase64Url, concat, sha256, utf8 } from "../util/bytes.ts";

// tagUint8Array: false — authenticators emit plain CBOR byte strings, never tag 64.
const cbor = new Encoder({ mapsAsObjects: false, useRecords: false, tagUint8Array: false } as ConstructorParameters<typeof Encoder>[0]);

export interface SoftAuthenticatorOptions {
  rpId: string;
  origin: string;
  aaguid?: Uint8Array;
  /** Flags: UP and UV on by default; BE/BS for a synced passkey. */
  uv?: boolean;
  backupEligible?: boolean;
  counter?: number;
}

export class SoftAuthenticator {
  private keyPair!: CryptoKeyPair;
  readonly credentialId = crypto.getRandomValues(new Uint8Array(16));
  counter: number;

  readonly opts: SoftAuthenticatorOptions;

  constructor(opts: SoftAuthenticatorOptions) {
    this.opts = opts;
    this.counter = opts.counter ?? 0;
  }

  async init(): Promise<this> {
    this.keyPair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return this;
  }

  private flags(at: boolean): number {
    let f = 0x01; // UP
    if (this.opts.uv ?? true) f |= 0x04;
    if (this.opts.backupEligible) f |= 0x08 | 0x10;
    if (at) f |= 0x40;
    return f;
  }

  private async authData(at: boolean, rpId = this.opts.rpId): Promise<Uint8Array> {
    const head = concat(await sha256(utf8(rpId)), new Uint8Array([this.flags(at)]), u32(this.counter));
    if (!at) return head;
    const jwk = await crypto.subtle.exportKey("jwk", this.keyPair.publicKey);
    const cose = new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, base64UrlToBytes(jwk.x!)],
      [-3, base64UrlToBytes(jwk.y!)],
    ]);
    const idLen = new Uint8Array([this.credentialId.length >> 8, this.credentialId.length & 0xff]);
    return concat(head, this.opts.aaguid ?? new Uint8Array(16), idLen, this.credentialId, cbor.encode(cose));
  }

  clientData(type: "webauthn.create" | "webauthn.get", challenge: string, origin = this.opts.origin): string {
    return JSON.stringify({ type, challenge, origin, crossOrigin: false });
  }

  /** The user handle from the registration options, returned on discoverable sign-ins. */
  userHandle?: string;

  async register(challenge: string, userHandle?: string) {
    this.userHandle = userHandle;
    const clientDataJSON = utf8(this.clientData("webauthn.create", challenge));
    const attObj = cbor.encode(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", await this.authData(true)]]));
    return {
      id: bytesToBase64Url(this.credentialId),
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      attestationObject: bytesToBase64Url(attObj),
    };
  }

  /** The same registration, shaped as the browser's PublicKeyCredential JSON (what SimpleWebAuthn expects). */
  async registrationJSON(challenge: string, userHandle?: string) {
    const r = await this.register(challenge, userHandle);
    return {
      id: r.id,
      rawId: r.id,
      type: "public-key" as const,
      response: { clientDataJSON: r.clientDataJSON, attestationObject: r.attestationObject, transports: ["internal" as const] },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }

  async authenticationJSON(challenge: string, opts: { origin?: string; rpId?: string } = {}) {
    const a = await this.assert(challenge, opts);
    return {
      id: a.id,
      rawId: a.id,
      type: "public-key" as const,
      response: { clientDataJSON: a.clientDataJSON, authenticatorData: a.authenticatorData, signature: a.signature, userHandle: this.userHandle },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }

  async assert(challenge: string, opts: { origin?: string; rpId?: string } = {}) {
    if (this.counter > 0 || this.opts.counter !== undefined) this.counter++;
    const clientDataJSON = utf8(this.clientData("webauthn.get", challenge, opts.origin));
    const authData = await this.authData(false, opts.rpId);
    const signed = concat(authData, await sha256(clientDataJSON));
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keyPair.privateKey, signed as BufferSource));
    return {
      id: bytesToBase64Url(this.credentialId),
      clientDataJSON: bytesToBase64Url(clientDataJSON),
      authenticatorData: bytesToBase64Url(authData),
      signature: bytesToBase64Url(rawToDer(raw)),
    };
  }
}

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

export function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.subarray(i);
    if (v[0]! & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([0x02, v.length]), v);
  };
  const half = raw.length / 2;
  const body = concat(int(raw.subarray(0, half)), int(raw.subarray(half)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

export function randomChallenge(): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}
