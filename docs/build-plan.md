# Build plan progress

The full plan lives in the AuthScope Build Plan doc. This file tracks what is in the repo.

## Weekend 1: the platform
- [x] Repo with folders for Terraform, GitOps apps, Helm charts, and the app
- [x] Terraform: kind cluster, Argo CD with Helm, root app
- [x] Argo CD app of apps: Envoy Gateway, cert-manager (intermediate CA under your mkcert root), Sealed Secrets, Gatekeeper
- [x] Two Gatekeeper policies (no privileged containers, limits required) and a proof script
- [x] Keycloak with its operator: realm, OIDC client that requires PKCE (S256), passkeys
- [ ] Done when a fresh `terraform apply` plus one Argo CD sync rebuilds everything
