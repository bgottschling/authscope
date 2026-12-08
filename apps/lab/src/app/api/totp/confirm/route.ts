import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { getSession } from "@/lib/session";
import { confirmTotp } from "@/lib/totp";

export const dynamic = "force-dynamic";

/** The first code typed back: turns the authenticator on and returns recovery codes. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; code?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  return json(await confirmTotp(b.runId, await getSession(req), b.code));
});
