#!/usr/bin/env bash
# Generates the lab's secrets and seals them with the key pair in .secrets/,
# so only the encrypted SealedSecrets land in Git.
#
#   scripts/seal-secrets.sh           seal only if any sealed file is missing
#   scripts/seal-secrets.sh --force   make new secrets and reseal everything
#
# Plain values go to .secrets/lab-credentials.txt (never committed).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT="$ROOT/.secrets/sealed-secrets.crt"
KUBESEAL="${KUBESEAL:-kubeseal}"
KUBECTL="${KUBECTL:-kubectl}"

KC_DIR="$ROOT/gitops/platform/keycloak"
APP_DIR="$ROOT/gitops/platform/authscope"
OBS_DIR="$ROOT/gitops/platform/observability"

FILES=(
  "$KC_DIR/sealed-keycloak-db.yaml"
  "$KC_DIR/sealed-realm-secrets.yaml"
  "$APP_DIR/sealed-authscope.yaml"
  "$OBS_DIR/sealed-grafana-admin.yaml"
)

[[ -f "$CERT" ]] || { echo "error: $CERT not found; run scripts/bootstrap-keys.sh first" >&2; exit 1; }
# Git Bash on Windows: native kubeseal needs a C:/... path.
command -v cygpath >/dev/null 2>&1 && CERT="$(cygpath -m "$CERT")"
command -v "$KUBESEAL" >/dev/null || { echo "error: kubeseal not found (set KUBESEAL=/path/to/kubeseal)" >&2; exit 1; }

if [[ "${1:-}" != "--force" ]]; then
  missing=0
  for f in "${FILES[@]}"; do [[ -f "$f" ]] || missing=1; done
  if [[ $missing -eq 0 ]]; then
    echo "All sealed secrets exist. Use --force to make new ones."
    exit 0
  fi
fi

mkdir -p "$KC_DIR" "$APP_DIR" "$OBS_DIR"
rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }

DB_PASSWORD="$(rand 32)"
CLIENT_SECRET="$(rand 40)"
SESSION_SECRET="$(rand 48)"
DEMO_PASSWORD="$(rand 16)"
GRAFANA_PASSWORD="$(rand 20)"

seal() { # name namespace outfile -- kubectl create secret args...
  local name="$1" ns="$2" out="$3"; shift 3
  "$KUBECTL" create secret generic "$name" --namespace "$ns" --dry-run=client -o yaml "$@" \
    | "$KUBESEAL" --cert "$CERT" --scope strict --format yaml >"$out"
  echo "sealed $ns/$name -> ${out#"$ROOT"/}"
}

seal keycloak-db keycloak "$KC_DIR/sealed-keycloak-db.yaml" \
  --from-literal=username=keycloak --from-literal=password="$DB_PASSWORD"

# One Secret per namespace: Keycloak reads the client secret and the demo
# user's password as realm-import placeholders.
seal realm-secrets keycloak "$KC_DIR/sealed-realm-secrets.yaml" \
  --from-literal=client-secret="$CLIENT_SECRET" --from-literal=demo-password="$DEMO_PASSWORD"

seal authscope authscope "$APP_DIR/sealed-authscope.yaml" \
  --from-literal=OIDC_CLIENT_SECRET="$CLIENT_SECRET" --from-literal=SESSION_SECRET="$SESSION_SECRET"

seal grafana-admin observability "$OBS_DIR/sealed-grafana-admin.yaml" \
  --from-literal=admin-user=admin --from-literal=admin-password="$GRAFANA_PASSWORD"

umask 077
cat >"$ROOT/.secrets/lab-credentials.txt" <<EOF
# AuthScope lab credentials (generated $(date -u +%Y-%m-%dT%H:%MZ)). Not in Git.
Keycloak demo user:   demo / $DEMO_PASSWORD
Grafana admin:        admin / $GRAFANA_PASSWORD
Keycloak admin:       kubectl -n keycloak get secret keycloak-initial-admin -o go-template='{{.data.username|base64decode}} / {{.data.password|base64decode}}'
Argo CD admin:        kubectl -n argocd get secret argocd-initial-admin-secret -o go-template='admin / {{.data.password|base64decode}}'
EOF
echo "Credentials written to .secrets/lab-credentials.txt"
echo "Commit the sealed files and push, so Argo CD can use them."
