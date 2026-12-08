// Breached passwords, checked the way the Pwned Passwords range API works:
// the app hashes the password with SHA-1 and sends only the first five hex
// characters (k-anonymity). The service answers with every breached hash
// that starts with them, and the app looks for the rest of its own hash
// locally, so the service never learns the password or even its full hash.

import type { Check } from "../types.ts";
import { COMMON_PASSWORDS } from "./common.ts";

/**
 * A made-up site's leak, for the credential-stuffing attack: usernames and
 * passwords as an attacker would buy them. Some of the lab's seeded
 * colleagues reused theirs, and so can you (with the policy off).
 */
export const MOCK_BREACH: readonly { username: string; password: string }[] = [
  { username: "alice", password: "sunrise over the harbor 2019" },
  { username: "bob", password: "bobs-burger-stand-1984" },
  { username: "carol", password: "carol sings in the rain!" },
  { username: "dave", password: "dave.loves.mountain.bikes" },
  { username: "erin", password: "erin goes bragh 4ever" },
  { username: "frank", password: "frankie goes to the lake 1987" },
  { username: "grace", password: "amazing grace how sweet 22" },
  { username: "oscar", password: "trash can living is fine" },
  { username: "pat", password: "pat the cat sat on a mat" },
  { username: "quinn", password: "quinn the eskimo was here" },
  { username: "sam", password: "Password123" },
  { username: "tina", password: "tina turner simply the best" },
  { username: "uma", password: "letmein" },
  { username: "vince", password: "vince-the-prince-of-bel-air" },
  { username: "wendy", password: "wendy and the lost boys 07" },
  { username: "xavier", password: "qwerty123" },
  { username: "yara", password: "yara yara yara the ocean" },
  { username: "zoe", password: "zoe zebra zigzag zoom zoom" },
  { username: "admin", password: "admin123" },
  { username: "support", password: "Welcome1" },
];

/** Passwords seen in breaches, as far as the lab knows: the mock leak and the common list. */
export const LOCAL_BREACHED: readonly string[] = [...new Set([...MOCK_BREACH.map((b) => b.password), ...COMMON_PASSWORDS])];

export async function sha1Hex(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

/** What the app sends (prefix) and what it keeps to compare (suffix). */
export async function rangeQuery(password: string): Promise<{ prefix: string; suffix: string }> {
  const hash = await sha1Hex(password);
  return { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
}

/**
 * Times the suffix appears in a range answer ("SUFFIX:COUNT" per line).
 * Padding lines (sent with Add-Padding: true so the answer's size gives
 * nothing away) carry a count of 0 and never match.
 */
export function countInRange(body: string, suffix: string): number {
  for (const line of body.split(/\r?\n/)) {
    const [s, n] = line.trim().split(":");
    if (s?.toUpperCase() === suffix) return Number(n) || 0;
  }
  return 0;
}

let localHashes: Promise<Map<string, string[]>> | undefined;

/** The lab's own range API over LOCAL_BREACHED, so the check works with no network. */
export async function localRange(prefix: string): Promise<string> {
  localHashes ??= (async () => {
    const byPrefix = new Map<string, string[]>();
    for (const p of LOCAL_BREACHED) {
      for (const variant of new Set([p, p.charAt(0).toUpperCase() + p.slice(1)])) {
        const h = await sha1Hex(variant);
        const list = byPrefix.get(h.slice(0, 5)) ?? [];
        list.push(`${h.slice(5)}:1`);
        byPrefix.set(h.slice(0, 5), list);
      }
    }
    return byPrefix;
  })();
  return ((await localHashes).get(prefix) ?? []).join("\n");
}

export interface BreachResult {
  /** Times seen in breaches; 0 when not found. */
  count: number;
  source: string;
  /** False when the service couldn't be reached and the app went on without it. */
  checked: boolean;
}

export function checkBreach(r: BreachResult): Check {
  if (!r.checked) {
    return { id: "breach", label: "Not in a known breach", status: "warn", detail: `${r.source} didn't answer: accepted without the check (fail open). A stricter app refuses instead (fail closed).` };
  }
  return r.count > 0
    ? { id: "breach", label: "Not in a known breach", status: "fail", detail: `seen ${r.count.toLocaleString("en-US")} time${r.count === 1 ? "" : "s"} in breaches (${r.source}): credential stuffing tries it first`, ruleId: "PW-06" }
    : { id: "breach", label: "Not in a known breach", status: "pass", detail: `not found (${r.source})` };
}
