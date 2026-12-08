import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { getSession } from "@/lib/session";
import { confirmPhone } from "@/lib/sms";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; code?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  return json(await confirmPhone(b.runId, await getSession(req), b.code));
});
