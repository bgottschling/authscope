import { describe, expect, it } from "vitest";
import {
  base32Decode,
  base32Encode,
  checkCodeThrottling,
  checkReplay,
  checkSecretLength,
  checkSecretStorage,
  checkWindow,
  expectedGuesses,
  formatChance,
  guessChance,
  guessesWithin,
  hotp,
  otpauthUri,
  secondsLeft,
  timeStep,
  totp,
  verifyTotp,
} from "../src/otp/index";
import { utf8 } from "../src/util/bytes";

// The secrets the RFCs' test vectors use: "12345678901234567890", repeated to
// fit each hash's block in RFC 6238's SHA-256 and SHA-512 cases.
const RFC_SECRET = utf8("12345678901234567890");
const RFC_SECRET_256 = utf8("12345678901234567890123456789012");
const RFC_SECRET_512 = utf8("1234567890123456789012345678901234567890123456789012345678901234");

describe("base32 (RFC 4648)", () => {
  it("round-trips and matches the RFC's examples", () => {
    expect(base32Encode(utf8("foobar"))).toBe("MZXW6YTBOI");
    expect(base32Encode(utf8("fo"))).toBe("MZXQ");
    expect(new TextDecoder().decode(base32Decode("mzxw 6ytb-oi=="))).toBe("foobar");
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
    expect(base32Encode(bytes)).toHaveLength(32);
  });

  it("refuses characters outside the alphabet", () => {
    expect(() => base32Decode("ABC1")).toThrow(/not base32/);
  });
});

describe("HOTP (RFC 4226, appendix D)", () => {
  it("produces the RFC's codes for counters 0 to 9", async () => {
    const expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
    for (let c = 0; c < 10; c++) expect((await hotp(RFC_SECRET, c)).code).toBe(expected[c]);
  });

  it("shows its work: offset, slice and the 31-bit number", async () => {
    // RFC 4226 section 5.4's worked example uses this HMAC; counter 0 gives the
    // first test vector, and the trace must reproduce it from the parts.
    const t = await hotp(RFC_SECRET, 0);
    expect(t.counter).toBe("0000000000000000");
    expect(t.hmac).toBe("cc93cf18508d94934c64b65d8ba7667fb7cde4b0");
    expect(t.offset).toBe(0x0);
    expect(t.slice).toBe("cc93cf18");
    expect(t.binary).toBe(0x4c93cf18);
    expect(t.binary % 1_000_000).toBe(755224);
  });
});

describe("TOTP (RFC 6238, appendix B)", () => {
  it.each([
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ])("at %i seconds", async (t, sha1, sha256, sha512) => {
    expect((await totp(RFC_SECRET, t, { digits: 8, period: 30, algorithm: "SHA1" })).code).toBe(sha1);
    expect((await totp(RFC_SECRET_256, t, { digits: 8, period: 30, algorithm: "SHA256" })).code).toBe(sha256);
    expect((await totp(RFC_SECRET_512, t, { digits: 8, period: 30, algorithm: "SHA512" })).code).toBe(sha512);
  });

  it("counts steps and the seconds left in one", () => {
    expect(timeStep(59)).toBe(1);
    expect(timeStep(60)).toBe(2);
    expect(secondsLeft(61)).toBe(29);
  });
});

describe("verifying a code", () => {
  const now = 1_765_000_013;
  const at = async (offsetSeconds: number) => (await totp(RFC_SECRET, now + offsetSeconds)).code;

  it("accepts the current code and a neighbor inside the window, and says how far off it was", async () => {
    const ok = await verifyTotp(RFC_SECRET, await at(0), { now, window: 1, replayProtection: true });
    expect(ok).toMatchObject({ ok: true, drift: 0 });
    const behind = await verifyTotp(RFC_SECRET, await at(-30), { now, window: 1, replayProtection: true });
    expect(behind).toMatchObject({ ok: true, drift: -1 });
    expect(behind.candidates.map((c) => c.drift)).toEqual([0, -1, 1]);
  });

  it("refuses a code outside the window, and one that isn't six digits", async () => {
    expect(await verifyTotp(RFC_SECRET, await at(-90), { now, window: 1, replayProtection: true })).toMatchObject({ ok: false, reason: "no-match" });
    expect(await verifyTotp(RFC_SECRET, await at(-90), { now, window: 3, replayProtection: true })).toMatchObject({ ok: true, drift: -3 });
    expect(await verifyTotp(RFC_SECRET, "12345", { now, window: 1, replayProtection: true })).toMatchObject({ ok: false, reason: "format" });
  });

  it("refuses a step already used, and an older one, when replay protection is on", async () => {
    const code = await at(0);
    const step = timeStep(now);
    expect(await verifyTotp(RFC_SECRET, code, { now, window: 1, lastUsedStep: step, replayProtection: true })).toMatchObject({ ok: false, reason: "replay" });
    expect(await verifyTotp(RFC_SECRET, await at(-30), { now, window: 1, lastUsedStep: step, replayProtection: true })).toMatchObject({ ok: false, reason: "replay" });
    expect(await verifyTotp(RFC_SECRET, code, { now, window: 1, lastUsedStep: step, replayProtection: false })).toMatchObject({ ok: true });
  });

  it("builds the otpauth URI an app scans", () => {
    expect(otpauthUri({ issuer: "AuthScope lab", account: "alice", secret: "JBSWY3DPEHPK3PXP" })).toBe(
      "otpauth://totp/AuthScope%20lab:alice?secret=JBSWY3DPEHPK3PXP&issuer=AuthScope+lab&algorithm=SHA1&digits=6&period=30",
    );
  });
});

describe("TOTP checks", () => {
  const space = { digits: 6, window: 1 };

  it("does the guessing math", () => {
    expect(expectedGuesses(space)).toBe(333_333);
    expect(guessChance(333_333, space)).toBeCloseTo(1 - Math.exp(-1), 3);
    expect(guessesWithin(0)).toBe(5);
    // 5 free tries, then waits of 1, 2, 4 ... 512 s, then 900 s each.
    expect(guessesWithin(86_400)).toBeGreaterThan(100);
    expect(guessesWithin(86_400)).toBeLessThan(120);
    expect(formatChance(0.0003)).toBe("0.03%, about 1 in 3,333");
    expect(formatChance(0.5)).toBe("50%");
  });

  it("passes per-account limits and fails limits a new sign-in resets (TOTP-03)", () => {
    expect(checkCodeThrottling("account", space)).toMatchObject({ status: "pass" });
    expect(checkCodeThrottling("account", space).detail).toMatch(/guesses a day/);
    expect(checkCodeThrottling("attempt", space)).toMatchObject({ status: "fail", ruleId: "TOTP-03" });
    expect(checkCodeThrottling("off", space)).toMatchObject({ status: "fail", ruleId: "TOTP-03" });
  });

  it("checks storage, replay, window and secret length", () => {
    expect(checkSecretStorage(false)).toMatchObject({ status: "fail", ruleId: "TOTP-01" });
    expect(checkSecretStorage(true).status).toBe("pass");
    expect(checkReplay(false)).toMatchObject({ status: "fail", ruleId: "TOTP-02" });
    expect(checkWindow(10)).toMatchObject({ status: "warn", ruleId: "TOTP-04" });
    expect(checkWindow(1).status).toBe("pass");
    expect(checkWindow(0).status).toBe("info");
    expect(checkSecretLength(10)).toMatchObject({ status: "fail", ruleId: "TOTP-05" });
    expect(checkSecretLength(20).status).toBe("pass");
  });
});
