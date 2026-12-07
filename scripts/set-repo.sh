#!/usr/bin/env bash
# Points every Argo CD Application at your fork: scripts/set-repo.sh https://github.com/you/authscope.git
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NEW="${1:?usage: set-repo.sh <git URL>}"
grep -rl 'github.com/bgottschling/authscope.git' "$ROOT/gitops" "$ROOT/infra/terraform/variables.tf" \
  | xargs sed -i "s#https://github.com/bgottschling/authscope.git#$NEW#g"
echo "repoURL set to $NEW"
