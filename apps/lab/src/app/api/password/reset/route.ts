import { readJson, validRunId, problem } from "@/lib/http";
import { requestReset } from "@/lib/reset";
import { json, post } from "@/lib/route";
import { sweep } from "@/lib/store";

export const dynamic = "force-dynamic";

/** Emails a reset link. With linkFromHost on, the link is built from this request's Host header, as a vulnerable app does. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; email?: string; leaky?: boolean; linkFromHost?: boolean; singleUse?: boolean; signOutEverywhere?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  await sweep();
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? undefined;
  // The host is the attacker's to choose when linkFromHost is on; the scheme is kept to http or https.
  const proto = (req.headers.get("x-forwarded-proto") ?? new URL(req.url).protocol.replace(":", "")) === "http" ? "http" : "https";
  const r = await requestReset(
    b.runId,
    b.email,
    { leaky: b.leaky === true, linkFromHost: b.linkFromHost === true, singleUse: b.singleUse !== false, signOutEverywhere: b.signOutEverywhere !== false },
    { host, proto },
  );
  return json(r, r.to ? 200 : 202);
});
