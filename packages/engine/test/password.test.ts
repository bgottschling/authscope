import { describe, expect, it } from "vitest";
import {
  bruteForceLog10,
  checkBreach,
  checkSprayDetection,
  countInRange,
  localRange,
  rangeQuery,
  SPRAY_PASSWORDS,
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

describe("breached passwords (k-anonymity)", () => {
  it("sends five hex characters and keeps the rest", async () => {
    const { prefix, suffix } = await rangeQuery("password123");
    expect(prefix).toBe("CBFDA");
    expect(prefix.length + suffix.length).toBe(40);
  });

  it("finds a breached password in the lab's own range answer", async () => {
    const { prefix, suffix } = await rangeQuery("frankie goes to the lake 1987");
    expect(countInRange(await localRange(prefix), suffix)).toBeGreaterThan(0);
    const fresh = await rangeQuery(`fresh ${Math.random()} passphrase`);
    expect(countInRange(await localRange(fresh.prefix), fresh.suffix)).toBe(0);
  });

  it("ignores padding lines with a count of 0", () => {
    expect(countInRange("ABC:0\r\nDEF:12", "ABC")).toBe(0);
    expect(countInRange("ABC:0\r\nDEF:12", "DEF")).toBe(12);
  });

  it("fails a breached password (PW-06) and warns when the service is down", () => {
    expect(checkBreach({ count: 3, source: "x", checked: true })).toMatchObject({ status: "fail", ruleId: "PW-06" });
    expect(checkBreach({ count: 0, source: "x", checked: false }).status).toBe("warn");
  });
});

describe("password spraying", () => {
  it("stays under per-account limits but shows up across accounts (PW-07)", () => {
    const attempts = ["a", "b", "c", "d", "e", "f"].flatMap((account) => SPRAY_PASSWORDS.map(() => ({ account, ok: false })));
    const checks = checkSprayDetection(attempts);
    expect(checks.find((c) => c.id === "throttle")).toMatchObject({ status: "fail", ruleId: "PW-07" });
    expect(checks.find((c) => c.id === "spray-detected")?.status).toBe("pass");
  });
});
