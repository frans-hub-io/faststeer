#!/usr/bin/env bash

export DRY_RUN=${FASTSTEER_DRY_RUN:-0}
export CREATED_CLUSTER=0
export CILIUM_VERSION=${CILIUM_VERSION:-1.20.5}
export CILIUM_REPO=${CILIUM_REPO:-https://helm.cilium.io}
export BUSYBOX_IMAGE=${FASTSTEER_BUSYBOX_IMAGE:-docker.io/library/busybox:1.38.0-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6}
export CDP_IMAGE=${FASTSTEER_CDP_IMAGE:-docker.io/chromedp/headless-shell:159.0.8154.59@sha256:61b560cea3966a0a935563cc1c4a17b92541bde7b75901301aef75576644d496}
export PLAYWRIGHT_VERSION=${FASTSTEER_PLAYWRIGHT_VERSION:-1.65.1}
export CALICO_VERSION=${CALICO_VERSION:-v3.33.1}
export CALICO_REPO=${CALICO_REPO:-https://docs.tigera.io/calico/charts}
export KYVERNO_CHART_VERSION=${KYVERNO_CHART_VERSION:-3.10.0}
export KYVERNO_REPO=${KYVERNO_REPO:-https://kyverno.github.io/kyverno}

playwright_image() {
  case "$1" in
    1.63.0) echo "mcr.microsoft.com/playwright:v1.63.0-noble@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27" ;;
    1.64.1) echo "mcr.microsoft.com/playwright:v1.64.1-noble@sha256:2f05f8a734509a7b3f26a912639488ee08f58a7b292d14d62271bcff9038768f" ;;
    1.65.1) echo "mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579" ;;
    *)
      printf 'error: no pinned Playwright image for %s\n' "$1" >&2
      return 1
      ;;
  esac
}

kind_node_image() {
  case "$1" in
    1.35) echo "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0" ;;
    1.36) echo "kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed" ;;
    1.37) echo "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5" ;;
    *)
      printf 'error: no pinned kind node image for Kubernetes %s\n' "$1" >&2
      return 1
      ;;
  esac
}

export PLAYWRIGHT_IMAGE=${FASTSTEER_PLAYWRIGHT_IMAGE:-$(playwright_image "$PLAYWRIGHT_VERSION")}
if [ -n "${FASTSTEER_KUBERNETES:-}" ] && [ -z "${FASTSTEER_KIND_NODE_IMAGE:-}" ]; then
  FASTSTEER_KIND_NODE_IMAGE=$(kind_node_image "$FASTSTEER_KUBERNETES")
  export FASTSTEER_KIND_NODE_IMAGE
fi
export PLAYWRIGHT_MINOR=${PLAYWRIGHT_VERSION%.*}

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
    { printf 'dry-run:'; printf ' %q' "$@"; printf '\n'; } 2>/dev/null || true
  else
    "$@"
  fi
}

ensure_cluster() {
  local name=$1 config=$2
  local image_args=()
  if [ -n "${FASTSTEER_KIND_NODE_IMAGE:-}" ]; then
    image_args=(--image "$FASTSTEER_KIND_NODE_IMAGE")
  fi
  if [ "$DRY_RUN" = "1" ] || ! kind get clusters 2>/dev/null | grep -qx "$name"; then
    run kind create cluster --name "$name" --config "$config" "${image_args[@]}" --wait "${3:-120s}"
    CREATED_CLUSTER=1
  fi
  run kubectl config use-context "kind-$name"
}

install_calico() {
  local values=$1 crds
  crds=$(mktemp)
  if [ "$DRY_RUN" = "1" ]; then
    run helm template calico-crds crd.projectcalico.org.v1 --repo "$CALICO_REPO" --version "$CALICO_VERSION"
    run kubectl apply --server-side -f "$crds"
  else
    helm template calico-crds crd.projectcalico.org.v1 --repo "$CALICO_REPO" --version "$CALICO_VERSION" > "$crds"
    kubectl apply --server-side -f "$crds"
  fi
  rm -f "$crds"
  run kubectl create namespace tigera-operator --dry-run=client -o yaml | run kubectl apply -f -
  run helm upgrade --install calico tigera-operator \
    --repo "$CALICO_REPO" --version "$CALICO_VERSION" \
    --namespace tigera-operator --values "$values" --wait --timeout 300s
  if [ "$DRY_RUN" != "1" ]; then
    for _ in $(seq 1 120); do
      kubectl -n calico-system get ds/calico-node >/dev/null 2>&1 && break
      sleep 2
    done
  fi
  run kubectl -n calico-system rollout status ds/calico-node --timeout=300s
  run kubectl wait --for=condition=Ready node --all --timeout=180s
}

install_kyverno() {
  local values=$1 policy_values=$2 policies=$3
  run helm upgrade --install kyverno kyverno \
    --repo "$KYVERNO_REPO" --version "$KYVERNO_CHART_VERSION" \
    --namespace kyverno --create-namespace --values "$values" --wait --timeout 300s
  run helm upgrade --install kyverno-policies kyverno-policies \
    --repo "$KYVERNO_REPO" --version "$KYVERNO_CHART_VERSION" \
    --namespace kyverno --values "$policy_values" --wait --timeout 300s
  run kubectl apply -f "$policies"
}

wait_policy_enforced() {
  local namespace=$1
  [ "$DRY_RUN" = "1" ] && return 0
  local probe out
  probe=$(printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: fs-policy-probe\n  namespace: %s\nspec:\n  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}\n  containers:\n    - name: c\n      image: docker.io/library/busybox:latest\n      resources: {requests: {cpu: 1m, memory: 8Mi}, limits: {memory: 8Mi}}\n      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}\n' "$namespace")
  for _ in $(seq 1 90); do
    if out=$(printf '%s\n' "$probe" | kubectl create --dry-run=server -f - 2>&1); then
      sleep 2
      continue
    fi
    if printf '%s' "$out" | grep -q 'faststeer-sample-disallow-latest-tag'; then
      log "policies enforced in $namespace: $(printf '%s' "$out" | head -c 200)"
      return 0
    fi
    sleep 2
  done
  die "the sample Kyverno policies are not enforced in $namespace after 180s: $out"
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

dump_session_pods() {
  local namespace=$1 pod
  for pod in $(kubectl -n "$namespace" get pods -l faststeer.franshub.io/session=true -o jsonpath='{.items[*].metadata.name}' 2>/dev/null | tr ' ' '\n' | head -n 20); do
    log "session pod $namespace/$pod"
    kubectl -n "$namespace" get pod "$pod" -o jsonpath='{.metadata.labels}{"\n"}{.status}{"\n"}' 2>&1 | head -c 8000
    printf '\n'
    for c in browser playwright-server browsers-path; do
      kubectl -n "$namespace" logs "$pod" -c "$c" --tail=80 2>/dev/null | sed "s/^/[$c] /"
      kubectl -n "$namespace" logs "$pod" -c "$c" --previous --tail=80 2>/dev/null | sed "s/^/[$c previous] /"
    done
  done
}

dump_node_capacity() {
  local node
  for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
    log "node $node capacity and requests"
    kubectl get node "$node" -o jsonpath='allocatable: {.status.allocatable}{"\n"}' 2>&1
    kubectl describe node "$node" 2>&1 | sed -n '/^Non-terminated Pods:/,/^Events:/p' | head -n 80
  done
}

summarize() {
  local file=$1 suite_status=${2:-0} total ok bad skipped
  total=$(grep -Ec '^(ok|not ok) ' "$file" || true)
  ok=$(grep -Ec '^ok ' "$file" || true)
  bad=$(grep -Ec '^not ok ' "$file" || true)
  skipped=$(grep -Ec '^ok .*# SKIP' "$file" || true)
  printf '== %s checks, %s ok (%s skipped), %s not ok\n' "$total" "$ok" "$skipped" "$bad"
  if [ "$suite_status" != "0" ]; then
    printf '== the suite script exited with status %s\n' "$suite_status"
    return 1
  fi
  [ "$bad" = "0" ]
}
