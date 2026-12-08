// HOTP (RFC 4226) and TOTP (RFC 6238): the one-time codes authenticator apps
// show. Each step of the computation is returned, not only the code, so the
// lab can draw how six digits come out of a 160-bit HMAC.

import { toHex } from "../util/bytes.ts";

export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";

const HASH: Record<OtpAlgorithm, string> = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

/** How one code was made, step by step. */
export interface HotpTrace {
  /** The moving factor as 8 bytes, big-endian, in hex. */
  counter: string;
  /** HMAC(secret, counter), in hex. */
  hmac: string;
  /** Dynamic truncation: the low 4 bits of the last byte pick where to read. */
  offset: number;
  /** The 4 bytes at that offset, in hex. */
  slice: string;
  /** Those bytes as a 31-bit number (the top bit cleared). */
  binary: number;
  /** binary mod 10^digits, zero-padded. */
  code: string;
}

function counterBytes(counter: number): Uint8Array {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("the counter must be a non-negative integer");
  const b = new Uint8Array(8);
  const view = new DataView(b.buffer);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);
  return b;
}

const keys = new WeakMap<Uint8Array, Map<OtpAlgorithm, Promise<CryptoKey>>>();

/** Imported once per secret and algorithm: brute-force simulations compute thousands of codes. */
function hmacKey(secret: Uint8Array, algorithm: OtpAlgorithm): Promise<CryptoKey> {
  let byAlg = keys.get(secret);
  if (!byAlg) keys.set(secret, (byAlg = new Map()));
  let key = byAlg.get(algorithm);
  if (!key) {
    key = crypto.subtle.importKey("raw", secret as BufferSource, { name: "HMAC", hash: HASH[algorithm] }, false, ["sign"]);
    byAlg.set(algorithm, key);
  }
  return key;
}

/** RFC 4226, section 5.3: HMAC the counter, then truncate to a few digits. */
export async function hotp(secret: Uint8Array, counter: number, digits = 6, algorithm: OtpAlgorithm = "SHA1"): Promise<HotpTrace> {
  const c = counterBytes(counter);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret, algorithm), c as BufferSource));
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary = ((mac[offset]! & 0x7f) << 24) | (mac[offset + 1]! << 16) | (mac[offset + 2]! << 8) | mac[offset + 3]!;
  return {
    counter: toHex(c),
    hmac: toHex(mac),
    offset,
    slice: toHex(mac.subarray(offset, offset + 4)),
    binary,
    code: String(binary % 10 ** digits).padStart(digits, "0"),
  };
}

export interface TotpParams {
  digits: number;
  /** Seconds each code lasts. */
  period: number;
  algorithm: OtpAlgorithm;
}

/** What every mainstream authenticator app assumes when the URI says nothing else. */
export const TOTP_DEFAULTS: TotpParams = { digits: 6, period: 30, algorithm: "SHA1" };

/** RFC 6238: T = floor((now - T0) / X), with T0 = 0. */
export function timeStep(unixSeconds: number, period = TOTP_DEFAULTS.period): number {
  return Math.floor(unixSeconds / period);
}

/** Seconds until the code at this moment changes. */
export function secondsLeft(unixSeconds: number, period = TOTP_DEFAULTS.period): number {
  return period - (Math.floor(unixSeconds) % period);
}

export async function totp(secret: Uint8Array, unixSeconds: number, p: TotpParams = TOTP_DEFAULTS): Promise<HotpTrace & { step: number }> {
  const step = timeStep(unixSeconds, p.period);
  return { step, ...(await hotp(secret, step, p.digits, p.algorithm)) };
}

export interface VerifyOptions {
  /** The server's clock, in Unix seconds. */
  now: number;
  /** Steps accepted either side of now: 1 allows a code from the previous or next 30 seconds. */
  window: number;
  /** The newest step already accepted for this account. */
  lastUsedStep?: number;
  /** Refuse a step at or before lastUsedStep (RFC 6238, section 5.2). */
  replayProtection: boolean;
  params?: TotpParams;
}

export interface Candidate {
  /** Steps from now: -1 is the previous code. */
  drift: number;
  step: number;
  code: string;
}

export type VerifyResult =
  | { ok: true; step: number; drift: number; current: number; candidates: Candidate[]; trace: HotpTrace }
  | { ok: false; reason: "no-match" | "replay" | "format"; step?: number; drift?: number; current: number; candidates: Candidate[] };

function sameDigits(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Checks a code against every step in the window, nearest first. Each
 * candidate is compared in full, so timing doesn't say which one was close.
 */
export async function verifyTotp(secret: Uint8Array, code: string, o: VerifyOptions): Promise<VerifyResult> {
  const p = o.params ?? TOTP_DEFAULTS;
  const current = timeStep(o.now, p.period);
  const drifts = [0];
  for (let d = 1; d <= o.window; d++) drifts.push(-d, d);
  const traces = await Promise.all(drifts.map((d) => hotp(secret, current + d, p.digits, p.algorithm)));
  const candidates: Candidate[] = drifts.map((d, i) => ({ drift: d, step: current + d, code: traces[i]!.code }));
  const typed = code.replace(/\s/g, "");
  if (!new RegExp(`^\\d{${p.digits}}$`).test(typed)) return { ok: false, reason: "format", current, candidates };

  let hit = -1;
  candidates.forEach((c, i) => {
    if (sameDigits(c.code, typed) && hit < 0) hit = i;
  });
  if (hit < 0) return { ok: false, reason: "no-match", current, candidates };
  const match = candidates[hit]!;
  if (o.replayProtection && o.lastUsedStep !== undefined && match.step <= o.lastUsedStep) {
    return { ok: false, reason: "replay", step: match.step, drift: match.drift, current, candidates };
  }
  return { ok: true, step: match.step, drift: match.drift, current, candidates, trace: traces[hit]! };
}

/** The provisioning URI an authenticator app reads from the QR code (Key Uri Format). */
export function otpauthUri(o: { issuer: string; account: string; secret: string; params?: TotpParams }): string {
  const p = o.params ?? TOTP_DEFAULTS;
  const label = `${encodeURIComponent(o.issuer)}:${encodeURIComponent(o.account)}`;
  const q = new URLSearchParams({ secret: o.secret, issuer: o.issuer, algorithm: p.algorithm, digits: String(p.digits), period: String(p.period) });
  return `otpauth://totp/${label}?${q.toString()}`;
}
