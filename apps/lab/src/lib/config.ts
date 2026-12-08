// Settings from the environment. Defaults run the passkey flows on
// http://localhost:3000 with no cluster (localhost counts as a secure context).

const publicUrl = new URL(process.env.PUBLIC_URL ?? "http://localhost:3000");
const oidcIssuer = process.env.OIDC_ISSUER ?? "https://idp.authscope.localtest.me/realms/authscope";

export const config = {
  publicUrl: publicUrl.origin,
  secure: publicUrl.protocol === "https:",
  rpId: process.env.RP_ID ?? publicUrl.hostname,
  rpName: "AuthScope lab",
  oidc: {
    issuer: oidcIssuer,
    clientId: process.env.OIDC_CLIENT_ID ?? "authscope-lab",
    clientSecret: process.env.OIDC_CLIENT_SECRET ?? "",
    redirectUri: `${publicUrl.origin}/api/oidc/callback`,
  },
  session: {
    cookie: process.env.NODE_ENV === "production" && publicUrl.protocol === "https:" ? "__Host-authscope" : "authscope",
    /** Set after a right password when a code is still due; holds no session. */
    mfaCookie: process.env.NODE_ENV === "production" && publicUrl.protocol === "https:" ? "__Host-authscope-mfa" : "authscope-mfa",
    mfaSeconds: 5 * 60,
    /** Ties a magic link to the browser that asked for it. */
    linkCookie: process.env.NODE_ENV === "production" && publicUrl.protocol === "https:" ? "__Host-authscope-link" : "authscope-link",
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
  /**
   * Where the lab sends its own email (codes, magic links, resets): Mailpit,
   * which keeps everything and delivers nothing. Its API serves each run's inbox.
   */
  mail: {
    smtpHost: process.env.SMTP_HOST ?? "127.0.0.1",
    smtpPort: Number(process.env.SMTP_PORT ?? 1025),
    apiUrl: (process.env.MAILPIT_API_URL ?? "http://127.0.0.1:8025").replace(/\/$/, ""),
    from: "AuthScope lab <no-reply@authscope.test>",
  },
  /**
   * SAML: the lab is a service provider. Keycloak's realm is one IdP (its
   * metadata gives its key); the lab's own mock IdP, which signs with a key
   * made at start-up and asks for no password, is the other.
   */
  saml: {
    spEntityId: `${publicUrl.origin}/api/saml/metadata`,
    acsUrl: `${publicUrl.origin}/api/saml/acs`,
    keycloak: {
      metadataUrl: process.env.SAML_IDP_METADATA_URL ?? `${oidcIssuer}/protocol/saml/descriptor`,
      /** Keycloak's IdP-initiated sign-in for the lab's client. */
      idpInitiatedUrl: `${oidcIssuer}/protocol/saml/clients/${publicUrl.hostname === "localhost" ? "authscope-lab-dev" : "authscope-lab"}`,
    },
    mock: { entityId: `${publicUrl.origin}/api/saml/mock-idp`, ssoUrl: `${publicUrl.origin}/api/saml/mock-idp/sso` },
    /** Another app that trusts the same IdP, for the audience attack. Reserved example names. */
    otherSp: { entityId: "https://other-app.example/saml", acsUrl: "https://other-app.example/saml/acs" },
  },
  /** Look-alike origin the phishing toggle pretends the browser recorded. */
  phishingOrigin: `${publicUrl.protocol}//${publicUrl.hostname.replace(/^([^.]+)/, "$1-login")}${publicUrl.port ? `:${publicUrl.port}` : ""}`,
};
