// Checks on the front-channel half of the authorization code flow.
// RFC 6749, RFC 7636 (PKCE), RFC 9700 (OAuth 2.0 Security BCP).

import type { Check } from "../types.ts";
import { bytesToBase64Url, sha256, utf8 } from "../util/bytes.ts";

export interface AuthorizeRequest {
  endpoint: string;
  params: Record<string, string>;
}

export function parseAuthorizeUrl(url: string): AuthorizeRequest {
  const u = new URL(url);
  return { endpoint: `${u.origin}${u.pathname}`, params: Object.fromEntries(u.searchParams) };
}

export function checkAuthorizeRequest(req: AuthorizeRequest, exp: { registeredRedirectUris?: string[] } = {}): Check[] {
  const p = req.params;
  const checks: Check[] = [];
  const rt = p.response_type ?? "";
  if (rt.split(" ").includes("token") || rt.split(" ").includes("id_token") && !rt.includes("code")) {
    checks.push({ id: "response-type", label: "Authorization code flow", status: "fail", detail: `response_type=${rt} is the implicit flow: tokens travel in the URL`, ruleId: "OIDC-11" });
  } else {
    checks.push({ id: "response-type", label: "Authorization code flow", status: rt === "code" ? "pass" : "warn", detail: `response_type=${rt || "(none)"}` });
  }

  const method = p.code_challenge_method;
  if (!p.code_challenge) {
    checks.push({ id: "pkce", label: "PKCE with S256", status: "fail", detail: "no code_challenge: a stolen code can be redeemed", ruleId: "OIDC-11" });
  } else if (method !== "S256") {
    checks.push({ id: "pkce", label: "PKCE with S256", status: "warn", detail: `code_challenge_method=${method ?? "plain (default)"}`, ruleId: "OIDC-11" });
  } else {
    checks.push({ id: "pkce", label: "PKCE with S256", status: "pass", detail: `challenge ${p.code_challenge.slice(0, 12)}…` });
  }

  checks.push({ id: "state", label: "state sent", status: p.state ? "pass" : "warn", detail: p.state ? undefined : "no state: nothing ties the callback to this browser", ruleId: p.state ? undefined : "OIDC-02" });

  const scopes = (p.scope ?? "").split(" ");
  if (scopes.includes("openid")) {
    checks.push({ id: "nonce", label: "nonce sent", status: p.nonce ? "pass" : "warn", detail: p.nonce ? undefined : "no nonce: an ID token could be replayed" });
  }

  if (p.redirect_uri) {
    if (exp.registeredRedirectUris?.length) {
      const ok = exp.registeredRedirectUris.includes(p.redirect_uri);
      checks.push({
        id: "redirect-uri",
        label: "redirect_uri is registered",
        status: ok ? "pass" : "fail",
        detail: ok ? p.redirect_uri : `${p.redirect_uri}${redirectHint(p.redirect_uri, exp.registeredRedirectUris)}`,
        ruleId: ok ? undefined : "OIDC-01",
      });
    } else {
      checks.push({ id: "redirect-uri", label: "redirect_uri", status: "info", detail: p.redirect_uri });
    }
  }
  return checks;
}

export function redirectHint(sent: string, registered: string[]): string {
  const norm = (u: string) => u.replace(/\/$/, "").replace("://127.0.0.1", "://localhost").toLowerCase();
  for (const r of registered) {
    if (norm(r) === norm(sent)) {
      if (r.replace(/\/$/, "") === sent.replace(/\/$/, "")) return ` (registered as ${r}: differs only by a trailing slash)`;
      if (r.includes("127.0.0.1") !== sent.includes("127.0.0.1")) return ` (registered as ${r}: localhost and 127.0.0.1 differ)`;
      return ` (registered as ${r}: differs in letter case)`;
    }
    try {
      const a = new URL(r);
      const b = new URL(sent);
      if (a.host === b.host && a.pathname === b.pathname && a.protocol !== b.protocol) return ` (registered as ${r}: http vs https; behind a proxy, see SES-01)`;
      if (a.hostname === b.hostname && a.pathname === b.pathname && a.port !== b.port) return ` (registered as ${r}: different port)`;
    } catch {
      /* not a URL */
    }
  }
  return ` (not among ${registered.length} registered URI(s))`;
}

export async function pkceChallengeFor(verifier: string): Promise<string> {
  return bytesToBase64Url(await sha256(utf8(verifier)));
}

export async function checkPkcePair(verifier: string | undefined, challenge: string): Promise<Check> {
  if (!verifier) {
    return { id: "pkce-verifier", label: "PKCE verifier matches the challenge", status: "fail", detail: "no code_verifier sent with the code", ruleId: "OIDC-03" };
  }
  const computed = await pkceChallengeFor(verifier);
  const ok = computed === challenge;
  return {
    id: "pkce-verifier",
    label: "PKCE verifier matches the challenge",
    status: ok ? "pass" : "fail",
    detail: ok ? "SHA-256 of the verifier equals the challenge sent at the start" : `SHA-256(verifier) = ${computed.slice(0, 12)}…, challenge = ${challenge.slice(0, 12)}…`,
    ruleId: ok ? undefined : "OIDC-03",
  };
}
