#!/usr/bin/env bash

export DRY_RUN=${FASTSTEER_DRY_RUN:-0}
export CREATED_CLUSTER=0
export CILIUM_VERSION=${CILIUM_VERSION:-1.20.5}
export CILIUM_REPO=${CILIUM_REPO:-https://helm.cilium.io}
export BUSYBOX_IMAGE=${FASTSTEER_BUSYBOX_IMAGE:-docker.io/library/busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6}
export CDP_IMAGE=${FASTSTEER_CDP_IMAGE:-docker.io/chromedp/headless-shell:159.0.8154.59@sha256:61b560cea3966a0a935563cc1c4a17b92541bde7b75901301aef75576644d496}
export PLAYWRIGHT_IMAGE=${FASTSTEER_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579}

log() {
  printf '== %s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

run() {
  if [ "$DRY_RUN" = "1" ]; then
    printf 'dry-run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

ensure_cluster() {
  local name=$1 config=$2
  if [ "$DRY_RUN" = "1" ] || ! kind get clusters 2>/dev/null | grep -qx "$name"; then
    run kind create cluster --name "$name" --config "$config" --wait "${3:-120s}"
    CREATED_CLUSTER=1
  fi
  run kubectl config use-context "kind-$name"
}

install_cilium() {
  local values=$1
  run helm upgrade --install cilium cilium \
    --repo "$CILIUM_REPO" --version "$CILIUM_VERSION" \
    --namespace kube-system --values "$values" --wait --timeout 300s
  run kubectl -n kube-system rollout status ds/cilium --timeout=300s
  run kubectl -n kube-system rollout status deploy/cilium-operator --timeout=300s
  run kubectl wait --for=condition=Ready node --all --timeout=180s
}

crictl_pull() {
  local cluster=$1
  shift
  local node image
  if [ "$DRY_RUN" = "1" ]; then
    printf 'dry-run: crictl pull on every node of %s:' "$cluster"
    printf ' %s' "$@"
    printf '\n'
    return 0
  fi
  for node in $(kind get nodes --name "$cluster"); do
    for image in "$@"; do
      bash "$REPO/.github/scripts/retry.sh" docker exec "$node" crictl pull "$image"
    done
  done
}

summarize() {
  local file=$1 total ok bad skipped
  total=$(grep -Ec '^(ok|not ok) ' "$file" || true)
  ok=$(grep -Ec '^ok ' "$file" || true)
  bad=$(grep -Ec '^not ok ' "$file" || true)
  skipped=$(grep -Ec '^ok .*# SKIP' "$file" || true)
  printf '== %s checks, %s ok (%s skipped), %s not ok\n' "$total" "$ok" "$skipped" "$bad"
  [ "$bad" = "0" ]
}
