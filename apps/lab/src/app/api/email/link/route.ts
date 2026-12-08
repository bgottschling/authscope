import { NextResponse } from "next/server";
import { config } from "@/lib/config";
import { sendMagicLink } from "@/lib/email";
import { readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { sweep } from "@/lib/store";

export const dynamic = "force-dynamic";

/** Emails a sign-in link; when links are bound, this browser gets the cookie that goes with it. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; email?: string; leaky?: boolean; oneClick?: boolean; bind?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  await sweep();
  const r = await sendMagicLink(b.runId, b.email, { leaky: b.leaky === true, oneClick: b.oneClick === true, bind: b.bind !== false });
  const res = NextResponse.json({ sent: r.sent, to: r.to }, { status: r.to ? 200 : 202, headers: { "Cache-Control": "no-store" } });
  if (r.nonce) {
    res.cookies.set(config.session.linkCookie, r.nonce, { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: 15 * 60 });
  }
  return res;
});
