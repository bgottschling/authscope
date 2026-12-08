import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { restoreSim } from "@/lib/sms";

export const dynamic = "force-dynamic";

/** Puts the number back on its owner's SIM after a swap. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  return json(await restoreSim(b.runId, b.username));
});
