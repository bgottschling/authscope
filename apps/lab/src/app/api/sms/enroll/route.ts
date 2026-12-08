import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { getSession } from "@/lib/session";
import { addPhone } from "@/lib/sms";

export const dynamic = "force-dynamic";

/** Adds a made-up phone number to the signed-in password account and texts it a code. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; simCheck?: boolean; limited?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  return json(await addPhone(b.runId, await getSession(req), { simCheck: b.simCheck !== false, limited: b.limited !== false }));
});
