import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { guessCodes, leakSecrets, replayCode } from "@/lib/totp";

export const dynamic = "force-dynamic";

/** The attacker's side: guess codes with the password in hand, replay a seen code, or leak the secrets. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; attack?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  switch (b.attack) {
    case "guess":
      return json(await guessCodes(b.runId, b.username));
    case "replay":
      return json(await replayCode(b.runId, b.username));
    case "leak":
      return json(await leakSecrets(b.runId, b.username));
    default:
      return problem(400, "attack must be guess, replay or leak");
  }
});
