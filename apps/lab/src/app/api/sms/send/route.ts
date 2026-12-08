import { config } from "@/lib/config";
import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { textSignInCode } from "@/lib/sms";

export const dynamic = "force-dynamic";

/** The code step's "text me a code": needs the ticket a right password set. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; simCheck?: boolean; limited?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const ticket = req.cookies.get(config.session.mfaCookie)?.value;
  return json(await textSignInCode(b.runId, ticket, { simCheck: b.simCheck !== false, limited: b.limited !== false }), 202);
});
