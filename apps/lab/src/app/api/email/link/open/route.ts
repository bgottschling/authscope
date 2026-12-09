import { NextResponse, type NextRequest } from "next/server";
import { config } from "@/lib/config";
import { openLink } from "@/lib/email";
import { esc, page } from "@/lib/html";
import { createSession } from "@/lib/session";

export const dynamic = "force-dynamic";

/**
 * The link in the email. Usually a page with a button (a GET changes
 * nothing); with one-click links on, the GET itself signs in.
 */
export async function GET(req: NextRequest) {
  const token = req.nextUrl.searchParams.get("token") ?? "";
  const nonce = req.cookies.get(config.session.linkCookie)?.value;
  const res = NextResponse.redirect(new URL("/lab", config.publicUrl), 303);
  const outcome = await openLink(token, nonce, "browser", (s) => createSession(res, s));
  if (outcome.result === "signed-in") {
    res.headers.set("Referrer-Policy", "same-origin");
    res.headers.set("Cache-Control", "no-store");
    return res;
  }
  if (outcome.result === "refused") {
    return page("Link refused", `<h1>That didn't work</h1><p>${esc(outcome.reason)}</p><p><a class="button" href="/lab">Back to the lab</a></p>`, 400);
  }
  return page(
    "Sign in",
    `<h1>Sign in to AuthScope lab</h1>
<p>Continue as <strong>${esc(outcome.username)}</strong>?</p>
<form method="post" action="/api/email/link/consume"><input type="hidden" name="token" value="${esc(token)}"><button type="submit">Continue</button></form>
<p class="hint">Opening this page used nothing up: only the button signs in. Didn't ask to sign in? Close this page.</p>`,
  );
}
