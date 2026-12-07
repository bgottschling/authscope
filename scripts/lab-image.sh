#!/usr/bin/env bash
# Builds the lab image from your working tree and loads it into the kind
# cluster under the tag Argo CD is deploying (charts/authscope/values-lab.yaml),
# so the lab runs your local code without a registry. pullPolicy is
# IfNotPresent, so the loaded image wins over GHCR.
#   scripts/lab-image.sh            build, load, restart the pod
#   scripts/lab-image.sh --no-restart
set -euo pipefail
cd "$(dirname "$0")/.."

CLUSTER="${CLUSTER:-authscope}"
REPO="$(sed -n -E 's/^  repository: (.*)$/\1/p' charts/authscope/values.yaml | head -1)"
TAG="$(sed -n -E 's/^  tag: (.*)$/\1/p' charts/authscope/values-lab.yaml | head -1)"
IMAGE="${REPO}:${TAG}"

echo "Building ${IMAGE}"
docker build -f apps/lab/Dockerfile -t "${IMAGE}" .
kind load docker-image "${IMAGE}" --name "${CLUSTER}"

if [[ "${1:-}" != "--no-restart" ]]; then
  # Delete the pod rather than `rollout restart`: a restart annotation is drift
  # from Git, and Argo CD's self-heal would roll it back.
  kubectl -n authscope delete pod -l app.kubernetes.io/name=authscope --wait=false
  kubectl -n authscope rollout status deploy/authscope --timeout=180s
fi
