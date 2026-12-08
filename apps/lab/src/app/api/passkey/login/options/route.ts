import { json, readJson, validRunId, problem } from "@/lib/http";
import { authenticationOptions } from "@/lib/passkey";
import { post } from "@/lib/route";
import { getSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const { runId, stepUp } = await readJson<{ runId?: string; stepUp?: boolean }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  let session;
  if (stepUp) {
    session = await getSession(req);
    if (!session?.userId) return problem(401, "step-up needs a passkey session first");
  }
  return json(await authenticationOptions(runId, session));
});
