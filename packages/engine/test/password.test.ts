import { describe, expect, it } from "vitest";
import {
  bruteForceLog10,
  checkPasswordPolicy,
  checkStorage,
  checkThrottling,
  crackTime,
  delayAfter,
  encodeArgon2id,
  OWASP_ARGON2ID,
  parseStoredSecret,
  passwordLength,
  secondsToGuess,
} from "../src/password/index";

const status = (checks: { id: string; status: string }[], id: string) => checks.find((c) => c.id === id)?.status;

describe("password policy (NIST SP 800-63B-4)", () => {
  it("accepts a long passphrase with no symbols or digits", () => {
    const checks = checkPasswordPolicy("plum kettle orbit lantern", { username: "alice" });
    expect(checks.filter((c) => c.status === "fail")).toEqual([]);
  });

  it("refuses short, common, repetitive and username-based passwords", () => {
    expect(status(checkPasswordPolicy("Tr0ub4dor&3"), "length")).toBe("fail");
    expect(checkPasswordPolicy("passwordpassword").find((c) => c.id === "common")).toMatchObject({ status: "fail", ruleId: "PW-03" });
    expect(status(checkPasswordPolicy("PASSWORDPASSWORD"), "common")).toBe("fail");
    expect(status(checkPasswordPolicy("abababababababab"), "repetitive")).toBe("fail");
    expect(status(checkPasswordPolicy("alice-has-a-long-password", { username: "Alice" }), "username")).toBe("fail");
  });

  it("counts Unicode code points, not UTF-16 units", () => {
    expect(passwordLength("🔑🔑🔑")).toBe(3);
  });
});

describe("password storage", () => {
  it("round-trips an Argon2id PHC string", () => {
    const salt = new Uint8Array(16).fill(7);
    const hash = new Uint8Array(32).fill(9);
    const phc = encodeArgon2id(OWASP_ARGON2ID, salt, hash);
    expect(phc).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/);
    const parsed = parseStoredSecret("argon2id", phc);
    expect(parsed.params).toEqual(OWASP_ARGON2ID);
    expect([...parsed.salt!]).toEqual([...salt]);
    expect(checkStorage(parsed).status).toBe("pass");
  });

  it("fails plain text (PW-01) and an unsalted fast hash (PW-02)", () => {
    expect(checkStorage({ scheme: "plain" })).toMatchObject({ status: "fail", ruleId: "PW-01" });
    expect(checkStorage({ scheme: "sha256" })).toMatchObject({ status: "fail", ruleId: "PW-02" });
  });

  it("warns on Argon2id below OWASP's minimum", () => {
    expect(checkStorage({ scheme: "argon2id", params: { memoryKiB: 4096, passes: 1, parallelism: 1 } }).status).toBe("warn");
  });
});

describe("online guessing", () => {
  it("doubles the wait after the free attempts, up to the cap", () => {
    expect([4, 5, 6, 7].map((f) => delayAfter(f))).toEqual([0, 1, 2, 4]);
    expect(delayAfter(40)).toBe(900);
  });

  it("makes 200 guesses take days instead of seconds", () => {
    expect(secondsToGuess(5)).toBe(0);
    expect(secondsToGuess(200)).toBeGreaterThan(40 * 3600);
    expect(checkThrottling(false, 200)).toMatchObject({ status: "fail", ruleId: "PW-04" });
  });

  it("estimates brute force for random passwords", () => {
    expect(bruteForceLog10("abcdefgh")).toBeCloseTo(8 * Math.log10(26));
    expect(crackTime(bruteForceLog10("abcdefgh"), 1e10)).toMatch(/s|ms/);
    expect(crackTime(bruteForceLog10("plum kettle orbit lantern"), 1e10)).toMatch(/years/);
  });
});
