import { sendSignInCode } from "@/lib/email";
import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { sweep } from "@/lib/store";

export const dynamic = "force-dynamic";

/** Emails a 6-digit sign-in code. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; email?: string; leaky?: boolean; limited?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  await sweep();
  const r = await sendSignInCode(b.runId, b.email, { leaky: b.leaky === true, limited: b.limited !== false });
  return json(r, r.to ? 200 : 202);
});
