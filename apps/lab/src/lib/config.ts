// Settings from the environment. Defaults run the passkey flows on
// http://localhost:3000 with no cluster (localhost counts as a secure context).

const publicUrl = new URL(process.env.PUBLIC_URL ?? "http://localhost:3000");

export const config = {
  publicUrl: publicUrl.origin,
  secure: publicUrl.protocol === "https:",
  rpId: process.env.RP_ID ?? publicUrl.hostname,
  rpName: "AuthScope lab",
  oidc: {
    issuer: process.env.OIDC_ISSUER ?? "https://idp.authscope.localtest.me/realms/authscope",
    clientId: process.env.OIDC_CLIENT_ID ?? "authscope-lab",
    clientSecret: process.env.OIDC_CLIENT_SECRET ?? "",
    redirectUri: `${publicUrl.origin}/api/oidc/callback`,
  },
  session: {
    cookie: process.env.NODE_ENV === "production" && publicUrl.protocol === "https:" ? "__Host-authscope" : "authscope",
    /** Set after a right password when a code is still due; holds no session. */
    mfaCookie: process.env.NODE_ENV === "production" && publicUrl.protocol === "https:" ? "__Host-authscope-mfa" : "authscope-mfa",
    mfaSeconds: 5 * 60,
    lifetimeSeconds: 15 * 60,
    /** A sensitive action needs a passkey check this recent. */
    stepUpSeconds: 2 * 60,
  },
  /**
   * Key material for what the lab encrypts at rest (TOTP secrets), from a
   * sealed Kubernetes Secret, never from the database. Local dev falls back to
   * a fixed value: fine for throwaway data, refused in production.
   */
  appSecret: process.env.SESSION_SECRET || (process.env.NODE_ENV === "production" ? "" : "authscope-local-dev-only"),
  /**
   * Pwned Passwords range API for the breach check at sign-up, such as
   * https://api.pwnedpasswords.com. Empty: the lab's own leak list only, and
   * nothing leaves the cluster.
   */
  pwnedPasswordsUrl: (process.env.PWNED_PASSWORDS_URL ?? "").replace(/\/$/, ""),
  /** The lab's mail catcher, where Keycloak's verification emails land. */
  mailUrl: process.env.MAIL_URL ?? "https://mail.authscope.localtest.me",
  /** Look-alike origin the phishing toggle pretends the browser recorded. */
  phishingOrigin: `${publicUrl.protocol}//${publicUrl.hostname.replace(/^([^.]+)/, "$1-login")}${publicUrl.port ? `:${publicUrl.port}` : ""}`,
};
