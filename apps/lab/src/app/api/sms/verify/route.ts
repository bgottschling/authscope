import { NextResponse } from "next/server";
import { config } from "@/lib/config";
import { readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { clearMfaCookie, createSession } from "@/lib/session";
import { verifyTextedCode } from "@/lib/sms";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; code?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const res = NextResponse.json({}, { headers: { "Cache-Control": "no-store" } });
  const result = await verifyTextedCode(b.runId, req.cookies.get(config.session.mfaCookie)?.value, b.code, (s) => createSession(res, s));
  clearMfaCookie(res);
  return NextResponse.json(result, { headers: res.headers });
});
