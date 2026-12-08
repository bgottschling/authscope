import { NextResponse, type NextRequest } from "next/server";
import { saml } from "@authscope/engine";
import { FlowError } from "@/lib/passkey";
import { consumeResponse } from "@/lib/saml";
import { createSession } from "@/lib/session";
import { popupPage } from "../../oidc/popup";

export const dynamic = "force-dynamic";

/**
 * The assertion consumer service: IdPs post here from their own pages, so
 * there's no same-origin check. Trust comes from the signature, the request
 * it answers, and the other checks, never from where the POST came from.
 */
export async function POST(req: NextRequest) {
  const form = await req.formData().catch(() => undefined);
  const encoded = form?.get("SAMLResponse");
  const relayState = form?.get("RelayState");
  if (typeof encoded !== "string" || !encoded) return popupPage("No SAMLResponse", "Nothing was posted.", false, undefined, undefined, "saml");
  let xml: string;
  try {
    xml = saml.decodePost(encoded);
  } catch {
    return popupPage("Bad SAMLResponse", "It isn't base64.", false, undefined, undefined, "saml");
  }
  const res = NextResponse.json({});
  try {
    const r = await consumeResponse(xml, typeof relayState === "string" ? relayState : undefined, { from: "browser", startSession: (s) => createSession(res, s), capture: true });
    return r.accepted
      ? popupPage("Signed in", `Signed in as ${r.subject} by SAML. Back to the lab.`, true, r.runId, res.headers, "saml")
      : popupPage("SAML response refused", `Refused at "${r.refusedBy?.label}": ${r.refusedBy?.detail ?? ""}`, false, r.runId, undefined, "saml");
  } catch (e) {
    return popupPage("SAML response refused", e instanceof FlowError ? e.message : (e as Error).message, false, undefined, undefined, "saml");
  }
}
