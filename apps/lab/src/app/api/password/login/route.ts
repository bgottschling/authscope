import { NextResponse } from "next/server";
import { readJson, validRunId, problem } from "@/lib/http";
import { signInWithPassword } from "@/lib/password";
import { post } from "@/lib/route";
import { createSession, setMfaCookie } from "@/lib/session";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; password?: string; leaky?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const res = NextResponse.json({}, { headers: { "Cache-Control": "no-store" } });
  const result = await signInWithPassword({ runId: b.runId, username: b.username ?? "", password: b.password ?? "", leaky: b.leaky === true }, (s) => createSession(res, s));
  if ("ticket" in result && result.ticket) {
    // A code is due: the browser gets a ticket for the code step, not a session.
    const { ticket, ...body } = result;
    setMfaCookie(res, ticket);
    return NextResponse.json(body, { headers: res.headers });
  }
  return NextResponse.json(result, { headers: res.headers });
});
