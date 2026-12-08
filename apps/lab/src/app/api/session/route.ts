import { NextResponse, type NextRequest } from "next/server";
import { emit } from "@/lib/events";
import { json, validRunId } from "@/lib/http";
import { post } from "@/lib/route";
import { clearSession, describeSession, getSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const session = await getSession(req);
  if (validRunId(runId)) {
    emit({ runId, from: "browser", to: "app", kind: "request", label: "GET /api/session (cookie attached)" });
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: session ? `200: signed in as ${session.subject}` : "401: no session",
      status: session ? "pass" : "info",
      payload: session ? describeSession(session) : undefined,
    });
  }
  return session ? json({ signedIn: true, ...describeSession(session) }) : json({ signedIn: false });
}

export const DELETE = post(async (req) => {
  const res = NextResponse.json({ signedIn: false });
  await clearSession(req, res);
  return res;
});
