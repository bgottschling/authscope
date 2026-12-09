import { NextResponse, type NextRequest } from "next/server";
import { config } from "@/lib/config";
import { consumeLink } from "@/lib/email";
import { sameOrigin } from "@/lib/http";
import { esc, page } from "@/lib/html";
import { createSession } from "@/lib/session";

export const dynamic = "force-dynamic";

/** The page's button: a form POST with the token. Signs in and returns to the lab. */
export async function POST(req: NextRequest) {
  if (!sameOrigin(req, config.publicUrl)) return page("Refused", "<h1>Cross-origin request refused</h1>", 403);
  const form = await req.formData().catch(() => undefined);
  const token = form?.get("token");
  const nonce = req.cookies.get(config.session.linkCookie)?.value;
  const res = NextResponse.redirect(new URL("/lab", config.publicUrl), 303);
  const outcome = await consumeLink(typeof token === "string" ? token : "", nonce, (s) => createSession(res, s));
  if (outcome.result !== "signed-in") {
    const reason = outcome.result === "refused" ? outcome.reason : "Something went wrong.";
    return page("Link refused", `<h1>That didn't work</h1><p>${esc(reason)}</p><p><a class="button" href="/lab">Back to the lab</a></p>`, 400);
  }
  res.cookies.set(config.session.linkCookie, "", { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: 0 });
  return res;
}
