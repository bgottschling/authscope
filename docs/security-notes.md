# Security notes

Choices the lab makes on purpose, and what each one costs.

| Choice | Why | Cost | Where to change it |
| --- | --- | --- | --- |
| cert-manager signs with the mkcert root | Browsers trust the lab's HTTPS with no warnings, which passkeys need. mkcert roots carry `pathlen:0`, so a name-constrained intermediate isn't possible. | The root's private key sits in the kind cluster (`cert-manager/authscope-ca`) and in local Terraform state. Anyone who can read those can mint certificates this machine trusts, for any name. Both stay on this machine. | Use a real domain with Let's Encrypt (DNS-01), or run `mkcert -uninstall` when you're done with the lab. |
| Sealed Secrets with a key you bring | Sealed files in Git stay readable after a cluster rebuild. | Whoever holds `.secrets/sealed-secrets.key` can open every sealed secret in the repo. | Rotate with `scripts/seal-secrets.sh --force` after a new key. |
| Gatekeeper enforced only in labeled namespaces | Upstream charts in platform namespaces aren't blocked by policies they never planned for. | Platform namespaces run without these two policies. | Label more namespaces `authscope.dev/policy=enforced`. |
| The lab app keeps state in memory | No database to run; a restart clears every test user and passkey. | One replica only; nothing survives a restart. | Fine for a lab; a real app needs a store. |
| Grafana lets anonymous visitors look | Dashboards open without a sign-in, which suits a lab on 127.0.0.1. The otel-lgtm image defaults anonymous visitors to Admin; the lab sets them to Viewer. | Anyone who can reach `grafana.authscope.localtest.me` can read every metric, trace and log. Changing dashboards, alert rules or data sources needs the sealed admin sign-in. | Set `GF_AUTH_ANONYMOUS_ENABLED=false` in `gitops/platform/observability/lgtm.yaml`. |
| The prober signs in with a passkey it registers itself | The SLOs need steady sign-ins, and a returning user is the path that matters most. | The prober's user (`synthetic-prober`) shows up in the lab, and its sign-ins count toward the SLOs. | `prober.enabled: false` in the chart's values. |
