import { NextResponse } from "next/server";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { readJson, validRunId, problem } from "@/lib/http";
import { authenticationVerify } from "@/lib/passkey";
import { post } from "@/lib/route";
import { createSession, getSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const { runId, response, attack, stepUp } = await readJson<{ runId?: string; response?: AuthenticationResponseJSON; attack?: string; stepUp?: boolean }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  const res = NextResponse.json({}, { headers: { "Cache-Control": "no-store" } });
  const session = stepUp ? await getSession(req) : undefined;
  if (stepUp && !session?.userId) return problem(401, "step-up needs a passkey session first");
  const result = await authenticationVerify(runId, response, {
    attack: attack === "phishing" ? "phishing" : undefined,
    stepUp: session,
    startSession: (s) => createSession(res, s),
  });
  return NextResponse.json(result, { headers: res.headers });
});
