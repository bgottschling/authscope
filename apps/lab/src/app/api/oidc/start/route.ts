import type { NextRequest } from "next/server";
import { oidc } from "@authscope/engine";
import { config } from "@/lib/config";
import { emit } from "@/lib/events";
import { validRunId } from "@/lib/http";
import { client, oidcConfig } from "@/lib/oidc";
import { saveOidcRequest, sweep } from "@/lib/store";
import { step } from "@/lib/telemetry";
import { popupPage } from "../popup";

export const dynamic = "force-dynamic";

const ATTACKS = new Set(["stolen-code", "edit-token"]);

/** Starts the authorization code flow with PKCE (S256), state and nonce, in a pop-up. */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const attackParam = req.nextUrl.searchParams.get("attack") ?? "";
  const attack = ATTACKS.has(attackParam) ? attackParam : undefined;
  if (!validRunId(runId)) return popupPage("Missing run", "Start the OIDC flow from the lab page.", false);
  await sweep();

  return step("oidc.authorize", { "authscope.run": runId, "authscope.attack": attack ?? "none" }, async () => {
    emit({ runId, from: "browser", to: "app", kind: "request", label: "GET /api/oidc/start" });
    let cfg;
    try {
      cfg = await oidcConfig();
    } catch (e) {
      emit({
        runId,
        from: "app",
        to: "idp",
        kind: "request",
        label: "Discovery failed",
        status: "fail",
        payload: { issuer: config.oidc.issuer, error: (e as Error).message, hint: "Is Keycloak running, and does Node trust its certificate (NODE_EXTRA_CA_CERTS)?" },
      });
      return popupPage("Keycloak is unreachable", `Discovery at ${config.oidc.issuer} failed: ${(e as Error).message}`, false, runId);
    }

    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
    const state = client.randomState();
    const nonce = client.randomNonce();
    await saveOidcRequest({ runId, state, nonce, codeVerifier, codeChallenge, attack, expiresAt: Date.now() + 10 * 60 * 1000 });

    const url = client.buildAuthorizationUrl(cfg, {
      redirect_uri: config.oidc.redirectUri,
      scope: "openid profile email",
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
      nonce,
    });
    const req2 = oidc.parseAuthorizeUrl(url.href);
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "302 to Keycloak's authorization endpoint",
      status: "pass",
      checks: oidc.checkAuthorizeRequest(req2, { registeredRedirectUris: [config.oidc.redirectUri] }),
      payload: {
        endpoint: req2.endpoint,
        params: req2.params,
        keptServerSide: { code_verifier: `${codeVerifier.slice(0, 6)}… (never leaves the app)` },
      },
    });
    emit({ runId, from: "browser", to: "idp", kind: "request", label: "GET /auth: Keycloak shows its sign-in page", payload: { note: "Sign in with the demo user, or with a passkey registered at Keycloak." } });
    return Response.redirect(url.href, 302);
  });
}
