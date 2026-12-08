#!/usr/bin/env bash
# Generates the lab's secrets and seals them with the key pair in .secrets/,
# so only the encrypted SealedSecrets land in Git.
#
#   scripts/seal-secrets.sh           seal only the secrets whose file is missing
#   scripts/seal-secrets.sh --force   make new values for every secret and reseal all
#
# Each secret is sealed on its own, so adding a new one never changes the
# others. That matters for database passwords: Postgres keeps the password it
# was initialized with, so a new one in the Secret would lock the app out.
# After --force, delete the Postgres volumes (or rebuild the cluster).
#
# Plain values go to .secrets/lab-credentials.txt (never committed).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT="$ROOT/.secrets/sealed-secrets.crt"
KUBESEAL="${KUBESEAL:-kubeseal}"
KUBECTL="${KUBECTL:-kubectl}"
CREDS="$ROOT/.secrets/lab-credentials.txt"

KC_DIR="$ROOT/gitops/platform/keycloak"
APP_DIR="$ROOT/gitops/platform/authscope"
OBS_DIR="$ROOT/gitops/platform/observability"

FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

[[ -f "$CERT" ]] || { echo "error: $CERT not found; run scripts/bootstrap-keys.sh first" >&2; exit 1; }
# Git Bash on Windows: native kubeseal needs a C:/... path.
command -v cygpath >/dev/null 2>&1 && CERT="$(cygpath -m "$CERT")"
command -v "$KUBESEAL" >/dev/null || { echo "error: kubeseal not found (set KUBESEAL=/path/to/kubeseal)" >&2; exit 1; }

mkdir -p "$KC_DIR" "$APP_DIR" "$OBS_DIR"
rand() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }
wanted() { [[ $FORCE -eq 1 || ! -f "$1" ]]; }

seal() { # name namespace outfile -- kubectl create secret args...
  local name="$1" ns="$2" out="$3"; shift 3
  "$KUBECTL" create secret generic "$name" --namespace "$ns" --dry-run=client -o yaml "$@" \
    | "$KUBESEAL" --cert "$CERT" --scope strict --format yaml >"$out"
  echo "sealed $ns/$name -> ${out#"$ROOT"/}"
}

NEW=()

if wanted "$KC_DIR/sealed-keycloak-db.yaml"; then
  seal keycloak-db keycloak "$KC_DIR/sealed-keycloak-db.yaml" \
    --from-literal=username=keycloak --from-literal=password="$(rand 32)"
fi

# The realm and the app share the OIDC client secret, so they're sealed together.
if wanted "$KC_DIR/sealed-realm-secrets.yaml" || wanted "$APP_DIR/sealed-authscope.yaml"; then
  CLIENT_SECRET="$(rand 40)"
  DEMO_PASSWORD="$(rand 16)"
  # Keycloak reads the client secret and the demo user's password as realm-import placeholders.
  seal realm-secrets keycloak "$KC_DIR/sealed-realm-secrets.yaml" \
    --from-literal=client-secret="$CLIENT_SECRET" --from-literal=demo-password="$DEMO_PASSWORD"
  seal authscope authscope "$APP_DIR/sealed-authscope.yaml" \
    --from-literal=OIDC_CLIENT_SECRET="$CLIENT_SECRET" --from-literal=SESSION_SECRET="$(rand 48)"
  NEW+=("Keycloak demo user:   demo / $DEMO_PASSWORD")
fi

if wanted "$OBS_DIR/sealed-grafana-admin.yaml"; then
  GRAFANA_PASSWORD="$(rand 20)"
  seal grafana-admin observability "$OBS_DIR/sealed-grafana-admin.yaml" \
    --from-literal=admin-user=admin --from-literal=admin-password="$GRAFANA_PASSWORD"
  NEW+=("Grafana admin:        admin / $GRAFANA_PASSWORD")
fi

# The lab's database: a superuser password for administration, and the
# password of the app's own role (see gitops/platform/authscope/postgres).
if wanted "$APP_DIR/sealed-authscope-db.yaml"; then
  DB_ADMIN_PASSWORD="$(rand 32)"
  seal authscope-db authscope "$APP_DIR/sealed-authscope-db.yaml" \
    --from-literal=admin-password="$DB_ADMIN_PASSWORD" --from-literal=app-password="$(rand 32)"
  NEW+=("Lab Postgres admin:   postgres / $DB_ADMIN_PASSWORD  (kubectl -n authscope exec -it postgres-0 -- psql -U postgres)")
fi

if [[ ${#NEW[@]} -eq 0 ]]; then
  echo "All sealed secrets exist. Use --force to make new ones."
  exit 0
fi

umask 077
if [[ $FORCE -eq 1 || ! -f "$CREDS" ]]; then
  cat >"$CREDS" <<EOF
# AuthScope lab credentials. Not in Git.
Keycloak admin:       kubectl -n keycloak get secret keycloak-initial-admin -o go-template='{{.data.username|base64decode}} / {{.data.password|base64decode}}'
Argo CD admin:        kubectl -n argocd get secret argocd-initial-admin-secret -o go-template='admin / {{.data.password|base64decode}}'
EOF
fi
{
  echo "# Added $(date -u +%Y-%m-%dT%H:%MZ)"
  printf '%s\n' "${NEW[@]}"
} >>"$CREDS"
echo "Credentials written to .secrets/lab-credentials.txt"
[[ $FORCE -eq 1 ]] && echo "Database passwords changed: delete the Postgres volumes or rebuild the cluster before syncing."
echo "Commit the sealed files and push, so Argo CD can use them."
