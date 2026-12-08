# Build plan progress

The full plan lives in the AuthScope Build Plan doc. This file tracks what is in the repo.

## Weekend 1: the platform
- [x] Repo with folders for Terraform, GitOps apps, Helm charts, and the app
- [x] Terraform: kind cluster, Argo CD with Helm, root app
- [x] Argo CD app of apps: Envoy Gateway, cert-manager (intermediate CA under your mkcert root), Sealed Secrets, Gatekeeper
- [x] Two Gatekeeper policies (no privileged containers, limits required) and a proof script
- [x] Keycloak with its operator: realm, OIDC client that requires PKCE (S256), passkeys
- [x] Done when a fresh `terraform apply` plus one Argo CD sync rebuilds everything

## Weekend 2: the app and its pipeline
- [x] Shared engine (`packages/engine`): passkey and OIDC checks, each tied to a rule ID, with unit tests
- [x] Lab app: passkey registration, sign-in and step-up, and OIDC with PKCE against Keycloak, drawn live step by step
- [x] Helm chart (`charts/authscope`), deployed by Argo CD behind Envoy Gateway with the lab's certificate
- [x] GitHub Actions: tests, Trivy gate (SARIF to code scanning), GHCR push with SBOM and provenance, deploy by commit to `values-lab.yaml`

## Weekend 3: attacks, telemetry and reliability
- [x] Attack toggles: PK-01, PK-03 to PK-07; OIDC-01 to OIDC-03, OIDC-05 to OIDC-07, OIDC-11
- [x] Mock verifier: a signed "verified person" claim bound to one passkey
- [x] OpenTelemetry: traces to Tempo, metrics to Prometheus, through the LGTM stack
- [x] Synthetic prober: a returning passkey user and the OIDC redirect, every 15 seconds, through the public URL
- [x] Two SLOs (99% of sign-ins succeed, 95% finish within 5 seconds) with multi-window burn-rate alerts, a dashboard and a [runbook](runbooks/signin-slo.md)
- [x] Lab state in Postgres, so passkeys and sessions survive restarts and deploys ([decision](decisions/0001-lab-state-in-postgres.md))
- [ ] A deliberate break, caught by the alerts, with a postmortem
- [ ] One-command setup (`scripts/up.sh`)
- [ ] README with a demo GIF

## Later
- [ ] Weekend 4: SAML in the shared engine, the inspector site, a Keycloak SAML client
- [ ] Weekend 5: the DevTools extension (WXT)
- [ ] Stretch: a kubebuilder operator
