#!/usr/bin/env bash
# Runs the lab in dev mode on http://localhost:3000. Passkeys work there with
# no cluster. If the cluster is up, OIDC uses its Keycloak too.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Node 24+. With nvm-windows, fall back to its newest v24 install.
if ! node -e 'process.exit(+process.versions.node.split(".")[0] >= 24 ? 0 : 1)' 2>/dev/null; then
  if [[ -n "${NVM_HOME:-}" ]]; then
    nvm_home="$(cygpath -u "$NVM_HOME" 2>/dev/null || echo "$NVM_HOME")"
    for d in "$nvm_home"/v24*; do [[ -x "$d/node.exe" || -x "$d/node" ]] && export PATH="$d:$PATH"; done
  fi
fi
node -e 'process.exit(+process.versions.node.split(".")[0] >= 24 ? 0 : 1)' || { echo "Node 24+ is required" >&2; exit 1; }

# Trust the lab CA so server-side calls to https://idp.authscope.localtest.me work.
if [[ -f "$ROOT/.secrets/root-ca.pem" ]]; then
  NODE_EXTRA_CA_CERTS="$(cygpath -w "$ROOT/.secrets/root-ca.pem" 2>/dev/null || echo "$ROOT/.secrets/root-ca.pem")"
  export NODE_EXTRA_CA_CERTS
fi

# The OIDC client secret lives only in the cluster (sealed in Git).
if [[ -z "${OIDC_CLIENT_SECRET:-}" ]] && command -v kubectl >/dev/null 2>&1; then
  if secret="$(kubectl -n authscope get secret authscope -o jsonpath='{.data.OIDC_CLIENT_SECRET}' 2>/dev/null)" && [[ -n "$secret" ]]; then
    OIDC_CLIENT_SECRET="$(printf '%s' "$secret" | base64 -d)"
    export OIDC_CLIENT_SECRET
  fi
fi

# Postgres for dev: a container on 127.0.0.1:5433, set up by the same init
# script as the cluster's, so the app runs as the same non-superuser role.
# Its data lives in the Docker volume authscope-dev-pgdata.
if [[ -z "${PGHOST:-}" ]]; then
  command -v docker >/dev/null 2>&1 || { echo "Docker is needed for the dev database (or set PGHOST and friends)" >&2; exit 1; }
  env_file="$ROOT/.secrets/dev-postgres.env"
  if [[ ! -f "$env_file" ]]; then
    mkdir -p "$ROOT/.secrets"
    (umask 077; printf 'POSTGRES_PASSWORD=%s
APP_DB_PASSWORD=%s
' "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" >"$env_file")
  fi
  # shellcheck disable=SC1090
  . "$env_file"
  name=authscope-dev-postgres
  if [[ -z "$(docker ps -q --filter "name=^${name}$")" ]]; then
    if [[ -n "$(docker ps -aq --filter "name=^${name}$")" ]]; then
      docker start "$name" >/dev/null
    else
      init="$ROOT/gitops/platform/authscope/postgres/init-app-role.sh"
      envf="$env_file"
      if command -v cygpath >/dev/null 2>&1; then init="$(cygpath -w "$init")"; envf="$(cygpath -w "$env_file")"; fi
      MSYS_NO_PATHCONV=1 docker run -d --name "$name" -p 127.0.0.1:5433:5432 --env-file "$envf"         -v authscope-dev-pgdata:/var/lib/postgresql         -v "$init:/docker-entrypoint-initdb.d/10-app-role.sh:ro"         postgres:18.7-alpine >/dev/null
    fi
    # Over TCP: during first-start init, Postgres listens on its socket only.
    for _ in $(seq 1 60); do
      MSYS_NO_PATHCONV=1 docker exec "$name" pg_isready -h 127.0.0.1 -U postgres -d authscope >/dev/null 2>&1 && break
      sleep 1
    done
  fi
  export PGHOST=127.0.0.1 PGPORT=5433 PGDATABASE=authscope PGUSER=authscope PGPASSWORD="$APP_DB_PASSWORD"
fi

# Mail for dev: Mailpit on 127.0.0.1:1025 (SMTP) and :8025 (inbox and API),
# the same mail catcher the cluster runs. Nothing leaves the machine.
if [[ -z "${SMTP_HOST:-}" ]] && command -v docker >/dev/null 2>&1; then
  name=authscope-dev-mailpit
  if [[ -z "$(docker ps -q --filter "name=^${name}$")" ]]; then
    if [[ -n "$(docker ps -aq --filter "name=^${name}$")" ]]; then
      docker start "$name" >/dev/null
    else
      MSYS_NO_PATHCONV=1 docker run -d --name "$name" -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025         -e MP_MAX_MESSAGES=500 -e MP_DISABLE_VERSION_CHECK=true axllent/mailpit:v1.34.1 >/dev/null
    fi
  fi
  export SMTP_HOST=127.0.0.1 SMTP_PORT=1025 MAILPIT_API_URL=http://127.0.0.1:8025 MAIL_URL=http://127.0.0.1:8025
fi

cd "$ROOT/apps/lab"
exec node node_modules/next/dist/bin/next dev -p "${PORT:-3000}"
