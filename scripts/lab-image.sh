#!/usr/bin/env bash
# Builds the lab and prober images from your working tree and loads them into
# the kind cluster under the tag Argo CD is deploying
# (charts/authscope/values-lab.yaml), so the cluster runs your local code
# without a registry. pullPolicy is IfNotPresent, so the loaded images win
# over GHCR.
#   scripts/lab-image.sh               build, load, restart the pods
#   scripts/lab-image.sh --no-restart
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER="${CLUSTER:-authscope}"
TAG="$(sed -n -E 's/^  tag: (.*)$/\1/p' charts/authscope/values-lab.yaml | head -1)"
# values.yaml lists the lab's repository first, then the prober's.
mapfile -t REPOS < <(sed -n -E 's/^ +repository: (.*)$/\1/p' charts/authscope/values.yaml)
declare -A APPS=([lab]="${REPOS[0]}" [prober]="${REPOS[1]}")

for app in lab prober; do
  image="${APPS[$app]}:${TAG}"
  echo "Building ${image}"
  docker build -f "apps/${app}/Dockerfile" -t "${image}" .
  kind load docker-image "${image}" --name "${CLUSTER}"
done

if [[ "${1:-}" != "--no-restart" ]]; then
  # Delete the pods rather than `rollout restart`: a restart annotation is
  # drift from Git, and Argo CD's self-heal would roll it back.
  kubectl -n authscope delete pod -l 'app.kubernetes.io/name in (authscope, authscope-prober)' --wait=false
  kubectl -n authscope rollout status deploy/authscope --timeout=180s
  kubectl -n authscope rollout status deploy/authscope-prober --timeout=180s || true
fi
