import type { NextRequest } from "next/server";
import { validRunId } from "@/lib/http";
import { FlowError } from "@/lib/passkey";
import { startSaml, type IdpName } from "@/lib/saml";
import { popupPage } from "../../oidc/popup";

export const dynamic = "force-dynamic";

/** SP-initiated sign-in: an AuthnRequest, sent to the IdP in the URL. */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const idp: IdpName = req.nextUrl.searchParams.get("idp") === "keycloak" ? "keycloak" : "mock";
  if (!validRunId(runId)) return popupPage("No run", "Open this from the lab.", false, undefined, undefined, "saml");
  try {
    const { url } = await startSaml(runId, idp);
    return new Response(null, { status: 302, headers: { Location: url, "Cache-Control": "no-store" } });
  } catch (e) {
    return popupPage("SAML sign-in didn't start", e instanceof FlowError ? e.message : (e as Error).message, false, runId, undefined, "saml");
  }
}
