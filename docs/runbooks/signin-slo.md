# Runbook: sign-in SLO alerts

Dashboard: **AuthScope: sign-in SLOs** in Grafana (https://grafana.authscope.localtest.me, folder AuthScope).

## The SLOs

| SLO | Objective | SLI | Source |
| --- | --- | --- | --- |
| Sign-in success | 99% of legitimate sign-ins succeed | `authscope_signin_attempts_total{attack="none",outcome!="rejected"}`, success over all | the lab |
| Sign-in time | 95% of passkey sign-ins finish within 5s | `authscope_signin_duration_seconds{method="passkey"}`, share under `le="5"` | the lab |

Attack runs (`attack!="none"`) are left out: they're meant to fail. So are `rejected` sign-ins, the user's own mistakes (a wrong password, or a throttled account): they say nothing about whether the service works. OIDC sign-in time is left out of the time SLO because it includes typing at Keycloak.

The lab only counts sign-ins that reach it. The synthetic prober (`apps/prober`) signs in every 15s from inside the cluster through the public URL, so DNS, the gateway, TLS and the lab all sit on its path. Its `authscope_probe_runs_total{reason=...}` shows failures the lab's metrics can't see.

## Alerts

| Alert | Fires when | Severity |
| --- | --- | --- |
| Sign-in success SLO burning fast | over 14.4% of sign-ins failed in both the last 1h and the last 5m | page |
| Sign-in success SLO burning slowly | over 6% failed in both the last 6h and the last 30m | ticket |
| Sign-in time SLO burning fast / slowly | over 72% (1h, 5m) or 30% (6h, 30m) of passkey sign-ins took over 5s | page / ticket |
| Synthetic passkey sign-in failing | the prober failed over half its sign-ins in 5m | page |
| Synthetic prober silent | no probe runs reported for 5m | ticket |

Burn rate 14.4 spends 2% of a 30-day budget in an hour (or a 7-day budget in about half a day). The short window makes the alert clear quickly once the cause is fixed.

## Triage

1. **Where does it break?** Look at the dashboard's *Synthetic probes by result* panel. The `reason` label says how far the request got:

   | reason | Meaning | Look at |
   | --- | --- | --- |
   | `dns` | the name didn't resolve in the cluster | the CoreDNS rewrite (`kubectl -n kube-system get cm coredns -o yaml`) |
   | `tls` | the certificate didn't verify | `kubectl -n gateway get certificate authscope-tls`, cert-manager logs, the `lab-root-ca` ConfigMap |
   | `network`, `timeout` | nothing answered | Envoy Gateway pods, the HTTPRoute, the lab pod |
   | `http-5xx` | the lab answered with an error | lab logs, the failed steps table (Tempo) |
   | `unknown-credential` | the lab no longer knows the prober's passkey | the lab's database (see below) |
   | `idp-http-*` | Keycloak didn't serve its sign-in page | `kubectl -n keycloak get keycloak,pods`, Keycloak logs |

2. **What did the lab see?** The *Failed sign-in steps* table lists lab spans that ended in an error. Open one to see the step, its attributes (`authscope.run`, `authscope.attack`) and the exception.

3. **Watch it live.** Open the lab and set the run to the prober's: in the browser console, `sessionStorage.setItem("authscope-run", "synthetic-prober"); location.reload()`. Each probe is drawn as it happens, with its checks.

4. **What changed?** `kubectl -n argocd get applications`, and `git log -5 -- charts gitops` for the last deploys. Argo CD's history shows which revision each app is at.

## Known causes

- **The lab's database lost its data** (volume deleted, `seal-secrets.sh --force` followed by a rebuild): every returning user fails with "unknown credential" until they register again. The prober registers a new passkey on its next run, so the alert clears by itself; real users would not recover. A plain restart or deploy of the lab doesn't cause this: its state is in Postgres (`kubectl -n authscope get pod postgres-0`, and `/api/ready` returns 503 while the lab can't reach it).
- **RP ID changed**: passkeys are bound to the RP ID they were made for. Changing `rpId` in the chart orphans every existing passkey (rule PK-01).
- **Clock skew or a slow node**: shows up in the time SLO first. Check node pressure with `kubectl top nodes`.

## Mitigate, then fix

- Roll back by reverting the deploy commit (`git revert`), not with `kubectl`: Argo CD's self-heal would undo a manual change.
- Silence a known-noisy alert in Grafana (Alerting → Silences) with a comment and an end time, never indefinitely.
