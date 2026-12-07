#!/usr/bin/env bash
# Makes the machine-specific keys the lab needs, once. Safe to rerun.
#
#   .secrets/root-ca.pem               your mkcert root (public part only)
#   .secrets/intermediate-ca(-key).pem a CA signed by that root, limited by
#                                      name constraints to the lab's domain;
#                                      cert-manager signs with this one
#   .secrets/sealed-secrets.{crt,key}  the Sealed Secrets key pair, so sealed
#                                      files in Git survive a cluster rebuild
#
# Nothing in .secrets/ is ever committed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOMAIN="${AUTHSCOPE_DOMAIN:-authscope.localtest.me}"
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

if [[ ! -f "$OUT/intermediate-ca.pem" ]]; then
  echo "Creating an intermediate CA limited to $DOMAIN"
  cat >"$OUT/intermediate.ext" <<EOF
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
nameConstraints = critical, permitted;DNS:$DOMAIN
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/intermediate-ca-key.pem"
  openssl req -new -key "$OUT/intermediate-ca-key.pem" \
    -subj "/O=AuthScope lab/CN=AuthScope lab intermediate CA" \
    -out "$OUT/intermediate.csr"
  openssl x509 -req -in "$OUT/intermediate.csr" \
    -CA "$CAROOT/rootCA.pem" -CAkey "$CAROOT/rootCA-key.pem" -CAcreateserial \
    -days 825 -sha256 -extfile "$OUT/intermediate.ext" \
    -out "$OUT/intermediate-ca.pem"
  rm -f "$OUT/intermediate.csr" "$OUT/intermediate.ext" "$CAROOT/rootCA.srl"
else
  echo "Intermediate CA already exists"
fi

if [[ ! -f "$OUT/sealed-secrets.key" ]]; then
  echo "Creating the Sealed Secrets key pair"
  openssl req -x509 -nodes -newkey rsa:4096 -days 3650 \
    -keyout "$OUT/sealed-secrets.key" -out "$OUT/sealed-secrets.crt" \
    -subj "/CN=sealed-secret/O=sealed-secret"
else
  echo "Sealed Secrets key pair already exists"
fi

chmod 600 "$OUT"/*.key "$OUT"/*-key.pem 2>/dev/null || true
echo "Keys are in $OUT"
