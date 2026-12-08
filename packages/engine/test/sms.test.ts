import { describe, expect, it } from "vitest";
import { checkSimSwap, checkTextLimits, checkWeakestFallback, originBoundCode, smsBody, textingCost } from "../src/sms/index";

describe("SMS", () => {
  it("writes an origin-bound text and reads it back", () => {
    const body = smsBody("482913", "authscope.localtest.me");
    expect(body.split("\n").at(-1)).toBe("@authscope.localtest.me #482913");
    expect(originBoundCode(body)).toEqual({ host: "authscope.localtest.me", code: "482913" });
    expect(originBoundCode("Your code is 1234")).toBeUndefined();
  });

  it("fails an unchecked recent SIM change (SMS-01) and passes a checked one", () => {
    expect(checkSimSwap(false, 2)).toMatchObject({ status: "fail", ruleId: "SMS-01" });
    expect(checkSimSwap(false)).toMatchObject({ status: "warn", ruleId: "SMS-01" });
    expect(checkSimSwap(true, 2).status).toBe("pass");
    expect(checkSimSwap(true, 8 * 24 * 60).detail).toMatch(/no SIM change/);
  });

  it("fails a weaker fallback (SMS-02) and unlimited texts (SMS-03)", () => {
    expect(checkWeakestFallback(true)).toMatchObject({ status: "fail", ruleId: "SMS-02" });
    expect(checkWeakestFallback(false).status).toBe("info");
    expect(checkTextLimits(false)).toMatchObject({ status: "fail", ruleId: "SMS-03" });
    expect(checkTextLimits(true).status).toBe("pass");
    expect(textingCost(100_000)).toBe("$5,000");
  });
});
