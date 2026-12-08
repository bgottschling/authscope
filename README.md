# AuthScope

AuthScope runs real sign-ins (passkeys, OIDC, SAML 2.0, passwords,
authenticator-app codes, texted codes over a simulated phone network, email
codes, magic links and password reset) and shows every step as it happens: the
challenge, what the browser signs, which checks pass or fail, and how each
request travels. Each method comes with the attacks that work against it. It
runs on a Kubernetes platform built from scratch with Terraform, Argo CD, Envoy
Gateway, cert-manager, Sealed Secrets, OPA Gatekeeper and OpenTelemetry.

> Work in progress. See the [roadmap](docs/roadmap.md) for what's done and what's next.

## Layout

| Path | What it is |
| --- | --- |
| `infra/terraform` | Creates the kind cluster and installs Argo CD with the root app |
| `gitops/apps` | Argo CD Applications (app of apps), ordered by sync wave |
| `gitops/platform` | Manifests: gateway, CA issuer, policies, Keycloak, observability |
| `charts/authscope` | Helm chart for the lab app |
| `apps/lab` | The Next.js lab: flows, attack toggles, live sequence diagram |
| `packages/engine` | Shared diagnosis engine: passkey, OIDC, password, one-time-code, email, SMS and SAML checks, each tied to a rule ID |
| `apps/site` | Local-only inspector site |
| `apps/extension` | DevTools panel extension |
| `scripts` | Key bootstrap, secret sealing, policy proof, one-command setup |

## Quick start

Needs Docker, kind, Terraform, kubectl, Helm, mkcert, kubeseal and Node 24.

```sh
mkcert -install                 # once: trust the local CA
scripts/bootstrap-keys.sh       # once: intermediate CA + Sealed Secrets key
scripts/seal-secrets.sh         # once: generate and seal the lab's secrets
cd infra/terraform && terraform init && terraform apply
```

Then open https://argocd.authscope.localtest.me and watch the platform sync.
`*.localtest.me` resolves to 127.0.0.1, so no hosts-file edits are needed.

Forking? Set `repo_url` in `infra/terraform/terraform.tfvars`, run
`scripts/set-repo.sh <your repo URL>`, and reseal with `scripts/seal-secrets.sh --force`,
because sealed secrets only open with the key that sealed them.
