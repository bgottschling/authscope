import type { Check } from "../types.ts";
import { bytesToBase64, base64ToBytes } from "../util/bytes.ts";

/** How the lab can store a password: the right way, and two wrong ones to compare. */
export type StorageScheme = "argon2id" | "sha256" | "plain";

export interface Argon2Params {
  /** Memory per guess, in KiB. */
  memoryKiB: number;
  /** Passes over that memory (t). */
  passes: number;
  parallelism: number;
}

/** OWASP's minimum for Argon2id: 19 MiB of memory, 2 passes, 1 lane. */
export const OWASP_ARGON2ID: Argon2Params = { memoryKiB: 19456, passes: 2, parallelism: 1 };

export interface ParsedSecret {
  scheme: StorageScheme;
  params?: Argon2Params;
  salt?: Uint8Array;
  hash?: Uint8Array;
}

const nopad = (s: string) => s.replace(/=+$/, "");

/** The PHC string format: $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>, base64 without padding. */
export function encodeArgon2id(params: Argon2Params, salt: Uint8Array, hash: Uint8Array): string {
  return `$argon2id$v=19$m=${params.memoryKiB},t=${params.passes},p=${params.parallelism}$${nopad(bytesToBase64(salt))}$${nopad(bytesToBase64(hash))}`;
}

export function parseStoredSecret(scheme: StorageScheme, secret: string): ParsedSecret {
  if (scheme !== "argon2id") return { scheme };
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(secret);
  if (!m) throw new Error("not an Argon2id PHC string");
  return {
    scheme,
    params: { memoryKiB: Number(m[1]), passes: Number(m[2]), parallelism: Number(m[3]) },
    salt: base64ToBytes(m[4]!),
    hash: base64ToBytes(m[5]!),
  };
}

/** What a database leak gives away, for one stored password. */
export function checkStorage(parsed: ParsedSecret): Check {
  const label = "Stored with a slow, salted hash";
  if (parsed.scheme === "plain") {
    return { id: "storage", label, status: "fail", detail: "plain text: whoever reads the table has the password, and every other site where it was reused", ruleId: "PW-01" };
  }
  if (parsed.scheme === "sha256") {
    return {
      id: "storage",
      label,
      status: "fail",
      detail: "SHA-256 with no salt: one GPU tries billions of guesses a second, and equal passwords have equal hashes, so one crack reveals every account that shares it",
      ruleId: "PW-02",
    };
  }
  const p = parsed.params!;
  const strong = p.memoryKiB * p.passes >= OWASP_ARGON2ID.memoryKiB * OWASP_ARGON2ID.passes;
  return {
    id: "storage",
    label,
    status: strong ? "pass" : "warn",
    detail: `Argon2id, ${Math.round(p.memoryKiB / 1024)} MiB and ${p.passes} passes per guess, ${parsed.salt?.length ?? 0}-byte random salt${strong ? "" : ": below OWASP's minimum (19 MiB, 2 passes)"}`,
    ruleId: strong ? undefined : "PW-02",
  };
}
