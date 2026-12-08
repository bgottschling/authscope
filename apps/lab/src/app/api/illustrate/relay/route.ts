import { readJson, validRunId, problem } from "@/lib/http";
import { illustrateRelay, RELAY_FACTORS, type RelayFactor } from "@/lib/illustrate";
import { json, post } from "@/lib/route";

export const dynamic = "force-dynamic";

/** Draws the phishing relay on the run's diagram. A script: nothing is sent anywhere. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; factor?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  if (!RELAY_FACTORS.includes(b.factor as RelayFactor)) return problem(400, "factor must be totp, email-code or passkey");
  return json(await illustrateRelay(b.runId, b.factor as RelayFactor));
});
