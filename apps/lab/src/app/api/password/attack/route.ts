import { readJson, validRunId, problem } from "@/lib/http";
import { guessOnline, leakAndCrack } from "@/lib/password";
import { json, post } from "@/lib/route";

export const dynamic = "force-dynamic";

/** The attacker's side: leak the table and crack it offline, or guess online. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; attack?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  if (b.attack === "leak") return json(await leakAndCrack(b.runId, b.username));
  if (b.attack === "guess") return json(await guessOnline(b.runId, b.username));
  return problem(400, "attack must be leak or guess");
});
