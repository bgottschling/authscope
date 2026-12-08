import { describe, expect, it } from "vitest";
import {
  checkEmailCodeLimits,
  checkLinkBinding,
  checkLinkOnGet,
  checkResetLinkOrigin,
  checkResetToken,
  checkSessionsAfterReset,
  checkUniformAnswer,
  emailGuessChance,
  emailGuessesPerDay,
} from "../src/email/index";

describe("email codes", () => {
  it("counts guesses a day under the limits, and without them", () => {
    expect(emailGuessesPerDay(true, 200)).toBe(5 * 5 * 24);
    expect(emailGuessesPerDay(false, 200)).toBe(200 * 86_400);
    expect(emailGuessChance(1_000_000)).toBeGreaterThan(0.6);
  });

  it("fails no limits (EMAIL-01)", () => {
    expect(checkEmailCodeLimits(false, 200)).toMatchObject({ status: "fail", ruleId: "EMAIL-01" });
    expect(checkEmailCodeLimits(true, 200).status).toBe("pass");
  });
});

describe("magic links", () => {
  it("fails sign-in on GET (EMAIL-02) and warns on unbound links (EMAIL-03)", () => {
    expect(checkLinkOnGet(true)).toMatchObject({ status: "fail", ruleId: "EMAIL-02" });
    expect(checkLinkOnGet(false).status).toBe("pass");
    expect(checkLinkBinding(false)).toMatchObject({ status: "warn", ruleId: "EMAIL-03" });
    expect(checkLinkBinding(true).status).toBe("pass");
  });
});

describe("password reset", () => {
  it("fails a link to another origin (RESET-01)", () => {
    expect(checkResetLinkOrigin("https://lab.example/reset?token=x", "https://lab.example").status).toBe("pass");
    expect(checkResetLinkOrigin("https://evil.test/reset?token=x", "https://lab.example")).toMatchObject({ status: "fail", ruleId: "RESET-01" });
  });

  it("fails reusable links (RESET-02) and surviving sessions (RESET-03)", () => {
    expect(checkResetToken(false, 7 * 24 * 60)).toMatchObject({ status: "fail", ruleId: "RESET-02" });
    expect(checkResetToken(true, 30).status).toBe("pass");
    expect(checkSessionsAfterReset(false, 1)).toMatchObject({ status: "fail", ruleId: "RESET-03" });
    expect(checkSessionsAfterReset(false, 0).status).toBe("warn");
    expect(checkSessionsAfterReset(true, 2).status).toBe("pass");
  });

  it("fails answers that say which accounts exist (PW-05)", () => {
    expect(checkUniformAnswer(true, "Reset")).toMatchObject({ status: "fail", ruleId: "PW-05" });
    expect(checkUniformAnswer(false, "Reset").status).toBe("pass");
  });
});
