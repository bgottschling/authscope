import { NextResponse } from "next/server";
import { verifySignInCode } from "@/lib/email";
import { readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { createSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; email?: string; code?: string }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const res = NextResponse.json({}, { headers: { "Cache-Control": "no-store" } });
  const result = await verifySignInCode(b.runId, b.email, b.code, (s) => createSession(res, s));
  return NextResponse.json(result, { headers: res.headers });
});
