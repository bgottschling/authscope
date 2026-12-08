import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { getSession } from "@/lib/session";
import { enrollTotp, parseSettings } from "@/lib/totp";

export const dynamic = "force-dynamic";

/** Sets up an authenticator for the signed-in password account. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; encrypted?: boolean; window?: number; throttle?: string; replayProtection?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  return json(await enrollTotp(b.runId, await getSession(req), parseSettings(b)));
});
