import type { NextRequest } from "next/server";
import { json, problem, validRunId } from "@/lib/http";
import { inbox, inboxDomain } from "@/lib/mail";

export const dynamic = "force-dynamic";

/** This run's mail, and only this run's: everything sent to <name>@<run tag>.inbox.test. */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  if (!validRunId(runId)) return problem(400, "run is required");
  try {
    return json({ domain: inboxDomain(runId), messages: await inbox(runId) });
  } catch (e) {
    return problem(502, `The mail catcher didn't answer: ${(e as Error).message}`, { domain: inboxDomain(runId), messages: [] });
  }
}
