import { json, readJson, validRunId, problem } from "@/lib/http";
import { registrationOptions } from "@/lib/passkey";
import { post } from "@/lib/route";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const { runId, username } = await readJson<{ runId?: string; username?: string }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  return json(await registrationOptions(runId, String(username ?? "").trim()));
});
