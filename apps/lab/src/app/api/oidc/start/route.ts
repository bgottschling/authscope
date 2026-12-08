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

/**
 * Starts the authorization code flow with PKCE (S256), state and nonce, in a
 * pop-up. With intent=register it asks Keycloak for its sign-up page instead
 * (prompt=create, from "Initiating User Registration via OpenID Connect").
 */
export async function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  const attackParam = req.nextUrl.searchParams.get("attack") ?? "";
  const attack = ATTACKS.has(attackParam) ? attackParam : undefined;
  const intent = req.nextUrl.searchParams.get("intent") === "register" ? "register" : "signin";
  if (!validRunId(runId)) return popupPage("Missing run", "Start the OIDC flow from the lab page.", false);
  await sweep();

  return step("oidc.authorize", { "authscope.run": runId, "authscope.attack": attack ?? "none", "authscope.intent": intent }, async () => {
    emit({ runId, from: "browser", to: "app", kind: "request", label: intent === "register" ? "GET /api/oidc/start?intent=register" : "GET /api/oidc/start" });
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
    // Sign-up takes longer than sign-in (a form, then an email), so allow 20 minutes.
    await saveOidcRequest({ runId, state, nonce, codeVerifier, codeChallenge, intent, attack, expiresAt: Date.now() + (intent === "register" ? 20 : 10) * 60 * 1000 });

    const prompts = cfg.serverMetadata().prompt_values_supported;
    if (intent === "register" && !(Array.isArray(prompts) && prompts.includes("create"))) {
      emit({
        runId,
        from: "app",
        to: "app",
        kind: "note",
        label: "Keycloak doesn't offer sign-up",
        status: "fail",
        payload: { prompt_values_supported: prompts, hint: "Turn on registrationAllowed in the realm (gitops/platform/keycloak/realm)." },
      });
      return popupPage("Sign-up is off", "Keycloak's discovery document doesn't list prompt=create: the realm doesn't allow registration.", false, runId);
    }

    const url = client.buildAuthorizationUrl(cfg, {
      redirect_uri: config.oidc.redirectUri,
      scope: "openid profile email",
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state,
      nonce,
      ...(intent === "register" ? { prompt: "create" } : {}),
    });
    const req2 = oidc.parseAuthorizeUrl(url.href);
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: intent === "register" ? "302 to Keycloak's authorization endpoint with prompt=create" : "302 to Keycloak's authorization endpoint",
      status: "pass",
      checks: oidc.checkAuthorizeRequest(req2, { registeredRedirectUris: [config.oidc.redirectUri] }),
      payload: {
        endpoint: req2.endpoint,
        params: req2.params,
        keptServerSide: { code_verifier: `${codeVerifier.slice(0, 6)}… (never leaves the app)` },
      },
    });
    emit(
      intent === "register"
        ? {
            runId,
            from: "browser",
            to: "idp",
            kind: "request",
            label: "GET /auth?prompt=create: Keycloak shows its sign-up form",
            payload: {
              steps: [
                "Fill in the form. The password policy is length, not symbols: at least 15 characters, and not your username or email.",
                `Keycloak emails a link to confirm the address. Open it from the lab's inbox: ${config.mailUrl}`,
                "The link finishes the sign-up, and Keycloak sends the browser back here with a code, like any sign-in.",
              ],
              why: "The app never sees the password: Keycloak owns the account, and the app learns about it from the ID token.",
            },
          }
        : { runId, from: "browser", to: "idp", kind: "request", label: "GET /auth: Keycloak shows its sign-in page", payload: { note: "Sign in with the demo user, or with a passkey registered at Keycloak." } },
    );
    return Response.redirect(url.href, 302);
  });
}
