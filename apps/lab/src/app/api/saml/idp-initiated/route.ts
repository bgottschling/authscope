import type { NextRequest } from "next/server";
import { config } from "@/lib/config";
import { emit } from "@/lib/events";
import { validRunId } from "@/lib/http";
import { popupPage } from "../../oidc/popup";

export const dynamic = "force-dynamic";

/** IdP-initiated sign-in starts at the IdP, with no request from the SP: sends the browser there, the run in RelayState. */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const keycloak = req.nextUrl.searchParams.get("idp") === "keycloak";
  if (!validRunId(runId)) return popupPage("No run", "Open this from the lab.", false, undefined, undefined, "saml");
  const target = keycloak ? config.saml.keycloak.idpInitiatedUrl : config.saml.mock.ssoUrl;
  emit({
    runId,
    from: "browser",
    to: keycloak ? "idp" : "labidp",
    kind: "request",
    label: `Starts at ${keycloak ? "Keycloak" : "the mock IdP"}: IdP-initiated, no AuthnRequest`,
    status: "info",
    payload: { url: `${target}?RelayState=…`, note: "The response will answer no request of the SP's: it's unsolicited, and the SP accepts it only if it allows IdP-initiated sign-in." },
  });
  return new Response(null, { status: 302, headers: { Location: `${target}?${new URLSearchParams({ RelayState: runId })}`, "Cache-Control": "no-store" } });
}
