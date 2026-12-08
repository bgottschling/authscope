import type { NextRequest } from "next/server";
import { json, problem, validRunId } from "@/lib/http";
import { phoneView } from "@/lib/sms";

export const dynamic = "force-dynamic";

/** The simulated phone: its number, whether it has service, and the texts it got. */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const username = req.nextUrl.searchParams.get("username") ?? "";
  if (!validRunId(runId)) return problem(400, "run is required");
  if (!/^[A-Za-z0-9._-]{1,32}$/.test(username)) return json({ phone: null, messages: [] });
  return json(await phoneView(runId, username));
}
