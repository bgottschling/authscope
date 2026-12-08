import { emit } from "@/lib/events";
import { config } from "@/lib/config";
import { json, readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { describeSession, sessionFromCookieValue } from "@/lib/session";
import { step } from "@/lib/telemetry";

export const dynamic = "force-dynamic";

/**
 * Attack toggle: the session cookie is copied into another browser profile.
 * The server only ever sees the cookie, so the replay works. That's the point:
 * passwordless sign-in doesn't protect a stolen session. Short lifetimes and
 * step-up for sensitive actions limit the damage.
 */
export const POST = post(async (req) => {
  const { runId } = await readJson<{ runId?: string }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  const stolen = req.cookies.get(config.session.cookie)?.value;
  return step("session.replay", { "authscope.run": runId, "authscope.attack": "cookie-replay" }, async () => {
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: "GET /api/session from another browser, with the copied cookie",
      status: "warn",
      payload: { userAgent: "a different browser profile", cookie: stolen ? `${config.session.cookie}=${stolen.slice(0, 6)}… (copied)` : "(none to copy)" },
    });
    const session = await sessionFromCookieValue(stolen);
    if (!session) {
      emit({ runId, from: "app", to: "attacker", kind: "response", label: "401: nothing to replay (sign in first)", status: "info" });
      return json({ replayed: false });
    }
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `200: the replay works, signed in as ${session.subject}`,
      status: "warn",
      payload: { ...describeSession(session), lesson: "The server can't tell the copy from the original. Passkeys protect sign-in, not the session cookie afterwards." },
    });

    const age = session.lastUserVerifiedAt ? (Date.now() - session.lastUserVerifiedAt) / 1000 : Infinity;
    const window = config.session.stepUpSeconds;
    const open = age <= window;
    emit({ runId, from: "attacker", to: "app", kind: "attack", label: "POST /api/session/sensitive (change email)", status: "warn" });
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: open ? `200 for another ${Math.round(window - age)}s: keep step-up windows short` : "401: step up with a passkey, which the attacker can't do",
      status: open ? "warn" : "pass",
      checks: [
        { id: "fresh-uv", label: `Passkey check in the last ${window / 60} min`, status: open ? "warn" : "pass", detail: open ? "still inside the window from the real sign-in" : "window closed: the attacker would need the user's authenticator" },
        { id: "lifetime", label: "Session lifetime", status: "info", detail: `${Math.round((session.expiresAt - Date.now()) / 1000)}s left of ${config.session.lifetimeSeconds}s` },
      ],
    });
    return json({ replayed: true, sensitiveAllowed: open });
  });
});
