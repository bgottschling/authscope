# Roadmap

What AuthScope covers, by track rather than by date. It started from the weekend
schedule in the AuthScope Build Plan doc and has since outgrown it. Order within
a track is the order the work happens in.

## Done

**Platform**
- [x] Terraform kind cluster; Argo CD app of apps, ordered by sync wave
- [x] Envoy Gateway, cert-manager (an intermediate CA under your mkcert root), Sealed Secrets
- [x] OPA Gatekeeper: no privileged containers, limits required, with a proof script
- [x] Keycloak with its operator: an OIDC client that requires PKCE (S256), passkeys on
- [x] A fresh `terraform apply` plus one Argo CD sync rebuilds everything

**The lab and its pipeline**
- [x] Shared engine (`packages/engine`): passkey and OIDC checks, each tied to a rule ID, with unit tests
- [x] Passkey registration, sign-in and step-up, and OIDC with PKCE against Keycloak, drawn live step by step
- [x] Attack toggles: PK-01, PK-03 to PK-07; OIDC-01 to OIDC-03, OIDC-05 to OIDC-07, OIDC-11
- [x] Mock verifier: a signed "verified person" claim bound to one passkey
- [x] Helm chart, GitHub Actions (tests, Trivy gate, GHCR with SBOM and provenance), deploy by commit

**Telemetry and reliability**
- [x] OpenTelemetry: traces to Tempo, metrics to Prometheus
- [x] Synthetic prober: a returning passkey user and the OIDC redirect, every 15 seconds
- [x] Two SLOs (99% of sign-ins succeed, 95% finish within 5 seconds), burn-rate alerts, a dashboard and a [runbook](runbooks/signin-slo.md)
- [x] Lab state in Postgres, so passkeys and sessions survive restarts and deploys ([decision](decisions/0001-lab-state-in-postgres.md))

## Sign-in methods

Every method gets both halves, registration and sign-in, drawn live, with the
attacks that work against it and the checks that stop them.

**OIDC sign-up**
- [x] Keycloak self-registration, started from the lab with `prompt=create`
- [x] Email verification through a mail catcher in the cluster; the `email_verified` claim and why an app must check it before trusting an email (OIDC-12)
- [x] Password policy: length over composition rules, as NIST SP 800-63B recommends

**Before passkeys: the older methods**
- [x] Passwords: how they're stored (plain text, a fast hash, Argon2id) and what a database leak gives away for each, cracked live
- [x] Online guessing against one account, and throttling that doubles the wait (PW-04)
- [x] Policy: 15 characters, a common-password list, no composition rules (NIST SP 800-63B-4)
- [x] Breach check at sign-up, k-anonymity style: the lab's own leak list, or the Pwned Passwords range API when configured (PW-06)
- [x] Credential stuffing with a mock leak, and password spraying with seasonal passwords, across a seeded directory of colleagues (PW-07)
- [x] TOTP authenticator apps: set-up by QR code, or a simulated app in the page with a clock you can set wrong; codes computed step by step (RFC 4226 and 6238); recovery codes
- [x] TOTP's weak spots: a secret stored in plain text (TOTP-01), a code accepted twice (TOTP-02), wrong-code limits per sign-in attempt instead of per account, as in AuthQuake (TOTP-03), a window wider than one step (TOTP-04); and stuffing that finds a password but stops at the code step
- [x] Email sign-in codes and magic links over real SMTP to the lab's mail catcher, read in each run's own inbox; the SMTP conversation drawn step by step
- [x] Their weak spots: no limit on code guesses or new codes (EMAIL-01), links that sign in on GET, which mail scanners use up (EMAIL-02), links any browser can use, so an attacker's own link signs you in as them (EMAIL-03)
- [x] Password reset: the link built from the Host header (RESET-01), links that work twice or for days (RESET-02), sessions that survive the reset (RESET-03), and a reset form that names real accounts by its answers or its timing (PW-05)
- [x] SMS codes over a simulated phone network: add a phone (a made-up 555-01xx number), confirm it by code, and sign in with a password and a texted code that carries an origin-bound last line (WebOTP); texts land on a phone drawn in the page
- [x] SMS's weak spots: a SIM swap the app doesn't ask the carrier about (SMS-01), "text me instead" undoing an authenticator app (SMS-02), texts with no send limit, which run up the bill and flood the phone (SMS-03), and why NIST SP 800-63B-4 calls the phone network restricted
- [x] Phishing relay, illustrated: a scripted walk-through on the diagram of a look-alike page relaying a password and a one-time code (authenticator, SMS or email) in real time, and the same relay getting nothing from a passkey. No page is built and nothing is sent; the passkey sign-in's phishing toggle runs the real origin check
- [x] Account enumeration through sign-in messages, timing and 429s, and sign-up's "taken" (PW-05)

**SAML 2.0**
- [x] SAML in the shared engine: both bindings, parsing, XML signature verification (xmldsigjs), and an SP's checks in order, each switchable, each tied to a rule ID (SAML-01 to SAML-08), tested against signed messages
- [x] The lab as the service provider, with SP- and IdP-initiated sign-in, through Keycloak (its key from the realm's SAML metadata) or the lab's mock IdP (no password, so the attacks need none)
- [x] Attacks on real signed responses: an unsigned assertion (SAML-01), signature wrapping (SAML-02), a comment in NameID (SAML-03), replay (SAML-04), another app's assertion (SAML-05), an expired copy (SAML-06), the attacker's own signing key (SAML-07), unsolicited responses (SAML-08), and a DOCTYPE with an external entity, always refused before parsing

## Reliability
- [ ] A deliberate break, caught by the alerts, with a postmortem
- [ ] One-command setup (`scripts/up.sh`)
- [ ] Backups for the lab's Postgres

## Experience
- [ ] A visual direction for the lab, agreed before building it
- [ ] Redesign the lab around it: layout, the live diagram, check results, mobile
- [ ] README with a demo GIF

## The public lab at gottschling.dev
- [ ] Sandboxes: each visitor gets their own runs, users and inbox, with quotas and cleanup
- [ ] Production platform: Let's Encrypt over Cloudflare DNS, secrets that never leave the provider, Cloudflare Access in front of admin UIs
- [ ] Low-cost hosting: static parts on Cloudflare Pages, the live lab on a small ARM VM with k3s

## Tools
- [ ] Inspector site: paste a SAML response, a JWT or a WebAuthn payload and see the same checks
- [ ] DevTools extension (WXT): the same checks on any site's sign-in traffic
- [ ] Stretch: a kubebuilder operator for lab sandboxes
