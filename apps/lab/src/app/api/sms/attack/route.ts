import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { floodTexts, simSwap } from "@/lib/sms";

export const dynamic = "force-dynamic";

/** The attacker's side: a SIM swap, or texts requested in a loop. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; attack?: string; simCheck?: boolean; limited?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const s = { simCheck: b.simCheck !== false, limited: b.limited !== false };
  switch (b.attack) {
    case "sim-swap":
      return json(await simSwap(b.runId, b.username, s));
    case "flood":
      return json(await floodTexts(b.runId, b.username, s));
    default:
      return problem(400, "attack must be sim-swap or flood");
  }
});
