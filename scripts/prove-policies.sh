#!/usr/bin/env bash
# Shows Gatekeeper at work: each bad pod must be denied, the good pod admitted.
# Uses server-side dry runs, so nothing is left behind.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KUBECTL="${KUBECTL:-kubectl}"
fail=0

split_docs() { awk -v dir="$2" 'BEGIN{n=0; f=dir"/doc0.yaml"} /^---/{n++; f=dir"/doc"n".yaml"; next} {print > f}' "$1"; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
split_docs "$ROOT/policy-tests/bad-pods.yaml" "$tmp"

for doc in "$tmp"/doc*.yaml; do
  grep -q '^kind:' "$doc" || continue
  name="$(awk '/^  name:/{print $2; exit}' "$doc")"
  if out="$("$KUBECTL" apply --dry-run=server -f "$doc" 2>&1)"; then
    echo "FAIL  $name was admitted"; fail=1
  else
    echo "PASS  $name denied: $(echo "$out" | grep -o '\[[a-z-]*\].*' | head -1)"
  fi
done

if out="$("$KUBECTL" apply --dry-run=server -f "$ROOT/policy-tests/good-pod.yaml" 2>&1)"; then
  echo "PASS  well-behaved admitted"
else
  echo "FAIL  well-behaved was denied: $out"; fail=1
fi
exit $fail
