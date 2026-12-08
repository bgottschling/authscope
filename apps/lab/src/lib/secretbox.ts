// Encryption at rest for secrets the server must read back, such as TOTP
// secrets: AES-256-GCM under a key derived from the app's secret, which lives
// outside the database. The additional data ties each ciphertext to its row,
// so a ciphertext copied onto another account doesn't decrypt.

import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { config } from "./config";

let cached: Buffer | undefined;

function key(): Buffer {
  if (!config.appSecret) throw new Error("SESSION_SECRET is not set: nothing to derive the encryption key from");
  return (cached ??= Buffer.from(hkdfSync("sha256", config.appSecret, "authscope", "secretbox v1: totp secrets", 32)));
}

export function seal(plaintext: string, aad: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key(), iv);
  c.setAAD(Buffer.from(aad));
  const body = Buffer.concat([c.update(plaintext, "utf8"), c.final(), c.getAuthTag()]);
  return `v1.${iv.toString("base64url")}.${body.toString("base64url")}`;
}

export function open(sealed: string, aad: string): string {
  const [v, iv, body] = sealed.split(".");
  if (v !== "v1" || !iv || !body) throw new Error("not a sealed value");
  const raw = Buffer.from(body, "base64url");
  const d = createDecipheriv("aes-256-gcm", key(), Buffer.from(iv, "base64url"));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]).toString("utf8");
}

let macKey: Buffer | undefined;

/**
 * A keyed hash for what's emailed: codes, link and reset tokens. A 6-digit
 * code has a million values, so a plain SHA-256 of it would fall to anyone
 * with the table; under a key kept outside the database it doesn't.
 */
export function mac(value: string): string {
  if (!config.appSecret) throw new Error("SESSION_SECRET is not set: nothing to derive the token key from");
  macKey ??= Buffer.from(hkdfSync("sha256", config.appSecret, "authscope", "email tokens v1", 32));
  return createHmac("sha256", macKey).update(value).digest("base64url");
}
