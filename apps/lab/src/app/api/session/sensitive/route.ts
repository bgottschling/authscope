import { emit } from "@/lib/events";
import { config } from "@/lib/config";
import { json, readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { getSession } from "@/lib/session";

export const dynamic = "force-dynamic";

/** A stand-in for "change my email": needs a passkey check in the last two minutes. */
export const POST = post(async (req) => {
  const { runId } = await readJson<{ runId?: string }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  const session = await getSession(req);
  emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/session/sensitive (change email)" });
  if (!session) {
    emit({ runId, from: "app", to: "browser", kind: "response", label: "401: not signed in", status: "fail" });
    return problem(401, "not signed in");
  }
  const age = session.lastUserVerifiedAt ? (Date.now() - session.lastUserVerifiedAt) / 1000 : Infinity;
  const fresh = age <= config.session.stepUpSeconds;
  const check = {
    id: "fresh-uv",
    label: `Passkey check in the last ${config.session.stepUpSeconds / 60} min`,
    status: fresh ? ("pass" as const) : ("fail" as const),
    detail: Number.isFinite(age) ? `last check ${Math.round(age)}s ago` : "no passkey check in this session (OIDC sessions must step up with a passkey)",
  };
  emit({
    runId,
    from: "app",
    to: "browser",
    kind: "response",
    label: fresh ? "200: sensitive action allowed" : "401: step up with your passkey first",
    status: fresh ? "pass" : "fail",
    checks: [check],
  });
  return fresh ? json({ ok: true }) : problem(401, "step_up_required");
});
