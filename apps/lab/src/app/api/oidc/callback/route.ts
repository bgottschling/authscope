import { NextResponse, type NextRequest } from "next/server";
import { oidc, util, type Check } from "@authscope/engine";
import { config } from "@/lib/config";
import { emit } from "@/lib/events";
import { client, oidcConfig } from "@/lib/oidc";
import { createSession, describeSession } from "@/lib/session";
import { takeOidcRequest } from "@/lib/store";
import { markFailed, recordSignIn, step } from "@/lib/telemetry";
import { popupPage } from "../popup";

export const dynamic = "force-dynamic";

const status = (checks: Check[]) => (checks.some((c) => c.status === "fail") ? "fail" : checks.some((c) => c.status === "warn") ? "warn" : "pass");

export async function GET(req: NextRequest) {
  const params = req.nextUrl.searchParams;
  const state = params.get("state") ?? "";
  // Read and deleted in one step: each state works for exactly one callback.
  const pending = state ? await takeOidcRequest(state) : undefined;
  if (!pending) {
    return popupPage("Unknown or expired state", "This callback doesn't match a sign-in this app started (OIDC-02). Start again from the lab.", false);
  }
  const { runId, attack, intent } = pending;
  const startedAt = pending.createdAt;

  return step("oidc.callback", { "authscope.run": runId, "authscope.attack": attack ?? "none", "authscope.intent": intent }, async () => {
    const error = params.get("error");
    const code = params.get("code") ?? "";
    emit({
      runId,
      from: "idp",
      to: "browser",
      kind: "response",
      label: error ? `302 back with error=${error}` : intent === "register" ? "Account created and email confirmed: 302 back with a one-time code" : "302 back to the app with a one-time code",
      status: error ? "fail" : "info",
      payload: error ? { error, error_description: params.get("error_description") } : { code: util.mask(code, 6), state, iss: params.get("iss") ?? undefined },
    });
    emit({
      runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "GET /api/oidc/callback",
      checks: [{ id: "state", label: "state matches the one this app sent", status: "pass", detail: `${state.slice(0, 10)}…` }],
      status: "pass",
    });
    if (error) {
      markFailed(error);
      recordSignIn("oidc", "failure", undefined, attack);
      return popupPage("Sign-in failed", `Keycloak returned ${error}.`, false, runId);
    }

    const cfg = await oidcConfig();
    const meta = cfg.serverMetadata();

    if (attack === "stolen-code") {
      // Worst case on purpose: the attacker also holds the client credentials
      // (a leaked secret, or a public client). Only the PKCE verifier is missing.
      emit({
        runId,
        from: "attacker",
        to: "idp",
        kind: "attack",
        label: "POST /token with the stolen code, but no code_verifier",
        status: "warn",
        payload: { grant_type: "authorization_code", code: util.mask(code, 6), redirect_uri: config.oidc.redirectUri, client_id: config.oidc.clientId, client_secret: "(assume leaked)", code_verifier: "(missing)" },
      });
      const r = await fetch(meta.token_endpoint!, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: config.oidc.redirectUri, client_id: config.oidc.clientId, client_secret: config.oidc.clientSecret }),
      });
      const body = (await r.json().catch(() => ({}))) as Record<string, unknown>;
      const refused = !r.ok;
      emit({
        runId,
        from: "idp",
        to: "attacker",
        kind: "response",
        label: refused ? `${r.status} ${String(body.error ?? "")}: the token endpoint refuses the code` : `${r.status}: tokens issued to the attacker`,
        status: refused ? "pass" : "fail",
        checks: [await oidc.checkPkcePair(undefined, pending.codeChallenge)],
        payload: { ...body, access_token: body.access_token ? "(issued!)" : undefined },
      });
    }

    const currentUrl = new URL(`${config.publicUrl}${req.nextUrl.pathname}${req.nextUrl.search}`);
    emit({
      runId,
      from: "app",
      to: "idp",
      kind: "request",
      label: "POST /token: code + code_verifier",
      checks: [await oidc.checkPkcePair(pending.codeVerifier, pending.codeChallenge)],
      status: "pass",
      payload: { grant_type: "authorization_code", code: util.mask(code, 6), redirect_uri: config.oidc.redirectUri, code_verifier: `${pending.codeVerifier.slice(0, 6)}…`, client_auth: "client_secret_post (secret masked)" },
    });

    let tokens;
    try {
      tokens = await client.authorizationCodeGrant(cfg, currentUrl, {
        pkceCodeVerifier: pending.codeVerifier,
        expectedState: state,
        expectedNonce: pending.nonce,
        idTokenExpected: true,
      });
    } catch (e) {
      const err = e as Error & { error?: string; error_description?: string };
      markFailed(err.error ?? err.message);
      recordSignIn("oidc", "failure", undefined, attack);
      emit({
        runId,
        from: "idp",
        to: "app",
        kind: "response",
        label: `Token request refused: ${err.error ?? err.message}`,
        status: "fail",
        payload: {
          error: err.error,
          error_description: err.error_description ?? err.message,
          why: attack === "stolen-code" ? "Keycloak burns a code on the first redemption attempt, even a failed one. The attacker got nothing, and the user simply signs in again." : undefined,
        },
      });
      return popupPage("Code exchange refused", `${err.error ?? ""} ${err.error_description ?? err.message}`.trim(), false, runId);
    }

    const idToken = tokens.id_token!;
    const decoded = oidc.decodeJwtParts(idToken);
    emit({
      runId,
      from: "idp",
      to: "app",
      kind: "response",
      label: "200: ID token and access token",
      status: "info",
      payload: {
        token_type: tokens.token_type,
        expires_in: tokens.expires_in,
        scope: tokens.scope,
        id_token: { header: decoded.header, payload: decoded.payload, signature: util.mask(decoded.signature, 6) },
        access_token: util.mask(tokens.access_token, 6),
        refresh_token: tokens.refresh_token ? util.mask(tokens.refresh_token, 6) : undefined,
      },
    });

    const jwks = (await (await fetch(meta.jwks_uri!)).json()) as { keys: JsonWebKey[] };
    emit({ runId, from: "app", to: "idp", kind: "request", label: "GET /certs: Keycloak's signing keys (JWKS)", status: "info", payload: { keys: jwks.keys.map((k) => ({ kid: (k as { kid?: string }).kid, kty: k.kty, alg: k.alg, use: (k as { use?: string }).use })) } });

    const { checks } = await oidc.checkIdToken(idToken, { issuer: meta.issuer, clientId: config.oidc.clientId, nonce: pending.nonce, jwks: jwks as never });
    emit({ runId, from: "app", to: "app", kind: "note", label: "Validates the ID token", status: status(checks), checks, payload: { kid: decoded.header.kid, alg: decoded.header.alg } });

    if (attack === "edit-token") {
      const [h, , s] = idToken.split(".");
      const forgedPayload = { ...decoded.payload, preferred_username: "admin", email: "admin@authscope.localtest.me" };
      const forged = `${h}.${util.bytesToBase64Url(util.utf8(JSON.stringify(forgedPayload)))}.${s}`;
      emit({ runId, from: "attacker", to: "app", kind: "attack", label: "Edits a claim in the ID token: preferred_username → admin", status: "warn", payload: { changed: { preferred_username: "admin", email: "admin@authscope.localtest.me" }, signature: "unchanged (the attacker can't re-sign)" } });
      const forgedResult = await oidc.checkIdToken(forged, { issuer: meta.issuer, clientId: config.oidc.clientId, nonce: pending.nonce, jwks: jwks as never });
      emit({ runId, from: "app", to: "attacker", kind: "response", label: "Rejected: the edited token fails its signature check", status: status(forgedResult.checks) === "fail" ? "pass" : "fail", checks: forgedResult.checks });
    }

    if (status(checks) === "fail") {
      recordSignIn("oidc", "failure", undefined, attack);
      return popupPage("ID token rejected", "The ID token failed validation; see the inspector.", false, runId);
    }

    const claims = decoded.payload;
    // The lab keys OIDC sessions on iss + sub and only shows the email, so an
    // unverified one is a warning here; an app that links accounts by email must fail it.
    const accountChecks = oidc.checkAccountClaims(claims);
    emit({
      runId,
      from: "app",
      to: "app",
      kind: "note",
      label: "Maps the token to an account",
      status: status(accountChecks),
      checks: accountChecks,
      payload: { sub: claims.sub, email: claims.email, email_verified: claims.email_verified, preferred_username: claims.preferred_username },
    });

    const res = NextResponse.json({});
    const session = await createSession(res, { method: "oidc", subject: String(claims.preferred_username ?? claims.sub), verifiedPerson: false, idTokenClaims: claims });
    recordSignIn("oidc", "success", (Date.now() - startedAt) / 1000, attack);
    emit({ runId, from: "app", to: "browser", kind: "response", label: `Signed in as ${session.subject} (Set-Cookie: session)`, status: "pass", payload: describeSession(session) });
    return popupPage(intent === "register" ? "Account created" : "Signed in", `${intent === "register" ? "Account created. " : ""}Signed in as ${session.subject}. Back to the lab.`, true, runId, res.headers);
  });
}
