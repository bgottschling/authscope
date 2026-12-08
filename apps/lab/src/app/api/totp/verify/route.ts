import { NextResponse } from "next/server";
import { config } from "@/lib/config";
import { readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { clearMfaCookie, createSession } from "@/lib/session";
import { verifySecondFactor } from "@/lib/totp";

export const dynamic = "force-dynamic";

/** The code step: a TOTP code or a recovery code, after a right password. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; code?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const res = NextResponse.json({}, { headers: { "Cache-Control": "no-store" } });
  const ticket = req.cookies.get(config.session.mfaCookie)?.value;
  const result = await verifySecondFactor({ runId: b.runId, ticket, code: b.code }, (s) => createSession(res, s));
  clearMfaCookie(res);
  return NextResponse.json(result, { headers: res.headers });
});
