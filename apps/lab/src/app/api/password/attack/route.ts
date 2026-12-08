import { readJson, validRunId, problem } from "@/lib/http";
import { credentialStuffing, enumerateUsers, guessOnline, leakAndCrack, passwordSpray } from "@/lib/password";
import { json, post } from "@/lib/route";

export const dynamic = "force-dynamic";

/**
 * The attacker's side. Against one account: leak the table and crack it
 * offline, or guess online. Across the directory: credential stuffing,
 * password spraying, and finding which usernames exist.
 */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; attack?: string; leaky?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  switch (b.attack) {
    case "leak":
      return json(await leakAndCrack(b.runId, b.username));
    case "guess":
      return json(await guessOnline(b.runId, b.username));
    case "stuff":
      return json(await credentialStuffing(b.runId));
    case "spray":
      return json(await passwordSpray(b.runId));
    case "enumerate":
      return json(await enumerateUsers(b.runId, b.leaky === true));
    default:
      return problem(400, "attack must be leak, guess, stuff, spray or enumerate");
  }
});
