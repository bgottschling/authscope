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

cd "$ROOT/apps/lab"
exec node node_modules/next/dist/bin/next dev -p "${PORT:-3000}"
