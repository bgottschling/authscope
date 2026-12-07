#!/usr/bin/env bash
# Makes the machine-specific keys the lab needs, once. Safe to rerun.
#
#   .secrets/root-ca.pem               your mkcert root (public part only), which
#                                      pods trust so they can call the gateway
#   .secrets/sealed-secrets.{crt,key}  the Sealed Secrets key pair, so sealed
#                                      files in Git survive a cluster rebuild
#   infra/terraform/local.auto.tfvars  where mkcert keeps its root, for Terraform
#
# cert-manager signs the lab's certificates with the mkcert root itself:
# mkcert roots carry pathlen:0, so they can't delegate to an intermediate CA.
# That puts the root's private key in the local cluster (and Terraform's local
# state). Both stay on this machine; see docs/security-notes.md.
#
# Nothing in .secrets/ or *.auto.tfvars is committed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/.secrets"
chmod 700 "$ROOT/.secrets" 2>/dev/null || true

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: $1 is not installed" >&2; exit 1; }; }
need mkcert
need openssl

# Git Bash on Windows: hand native tools C:/... paths, and keep openssl from
# rewriting "/CN=..." into a file path.
if command -v cygpath >/dev/null 2>&1; then
  export MSYS_NO_PATHCONV=1
  OUT="$(cygpath -m "$ROOT/.secrets")"
else
  OUT="$ROOT/.secrets"
fi

CAROOT="$(mkcert -CAROOT)"
CAROOT="${CAROOT//\\//}"
if [[ ! -f "$CAROOT/rootCA.pem" || ! -f "$CAROOT/rootCA-key.pem" ]]; then
  echo "error: no mkcert root CA in $CAROOT." >&2
  echo "Run 'mkcert -install' once. It creates the root and adds it to your trust stores." >&2
  exit 1
fi

cp "$CAROOT/rootCA.pem" "$OUT/root-ca.pem"
printf 'mkcert_caroot = "%s"\n' "$CAROOT" >"$ROOT/infra/terraform/local.auto.tfvars"
echo "Recorded mkcert's folder in infra/terraform/local.auto.tfvars"

if [[ ! -f "$OUT/sealed-secrets.key" ]]; then
  echo "Creating the Sealed Secrets key pair"
  openssl req -x509 -nodes -newkey rsa:4096 -days 3650 \
    -keyout "$OUT/sealed-secrets.key" -out "$OUT/sealed-secrets.crt" \
    -subj "/CN=sealed-secret/O=sealed-secret" 2>/dev/null
else
  echo "Sealed Secrets key pair already exists"
fi

chmod 600 "$OUT"/*.key 2>/dev/null || true
echo "Keys are in $OUT"
