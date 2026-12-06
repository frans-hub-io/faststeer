#!/usr/bin/env bash
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH='' cd -- "$here/../.." && pwd)
export REPO
. "$here/lib.sh"

CNI=${FASTSTEER_CNI:-cilium}
CLUSTER=${FASTSTEER_KIND_CLUSTER:-faststeer-cluster}
TEST_NAMESPACE=${FASTSTEER_TEST_NAMESPACE:-fs-it}
BROKER_IMAGE=${FASTSTEER_BROKER_IMAGE:-faststeer:cluster}
AGNHOST_IMAGE=${FASTSTEER_AGNHOST_IMAGE:-registry.k8s.io/e2e-test-images/agnhost:2.53}
HEADLESS_SHELL_IMAGE=${FASTSTEER_HEADLESS_SHELL_IMAGE:-docker.io/chromedp/headless-shell:158.0.8127.37@sha256:8c574e39f0db5c1d9efe7c472c6e0fcfc1d91ac0be70eb1dead0f2d52cf104cc}
KEEP_CLUSTER=${FASTSTEER_KEEP_CLUSTER:-0}
workdir=$(mktemp -d)
CREATED_CLUSTER=0

cleanup() {
  status=$?
  set +e
  if [ "$status" -ne 0 ] && [ "$DRY_RUN" != "1" ]; then
    kubectl get pods -A -o wide
    kubectl -n "$TEST_NAMESPACE" get pods,leases,networkpolicies -o wide
    kubectl -n "$TEST_NAMESPACE" get events --sort-by=.lastTimestamp
  fi
  if [ "$CREATED_CLUSTER" = "1" ] && [ "$KEEP_CLUSTER" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    kind delete cluster --name "$CLUSTER"
  fi
  rm -rf "$workdir"
  exit "$status"
}
trap cleanup EXIT

if [ "$DRY_RUN" = "1" ]; then
  log "dry run: commands are printed, not executed"
else
  for tool in docker kind kubectl helm cargo; do
    need "$tool"
  done
  docker image inspect "$BROKER_IMAGE" >/dev/null 2>&1 || die "image $BROKER_IMAGE is not built locally"
fi

log "kind cluster $CLUSTER ($CNI)"
case "$CNI" in
  cilium)
    ensure_cluster "$CLUSTER" "$here/kind-cilium.yaml"
    install_cilium "$here/cilium-values.yaml"
    expect=${FASTSTEER_EGRESS_EXPECT:-enforced}
    ;;
  kindnet)
    ensure_cluster "$CLUSTER" "$here/kind-kindnet.yaml"
    expect=${FASTSTEER_EGRESS_EXPECT:-}
    ;;
  *) die "FASTSTEER_CNI must be cilium or kindnet" ;;
esac
run kubectl wait --for=condition=Ready node --all --timeout=120s
run kubectl -n kube-system rollout status deploy/coredns --timeout=180s

log "images"
run kind load docker-image "$BROKER_IMAGE" --name "$CLUSTER"
crictl_pull "$CLUSTER" "$AGNHOST_IMAGE" "$HEADLESS_SHELL_IMAGE"

log "namespace and egress policy"
run kubectl create namespace "$TEST_NAMESPACE" --dry-run=client -o yaml | run kubectl apply -f -
run kubectl -n "$TEST_NAMESPACE" apply -f "$here/cluster-policy.yaml"

if [ "${FASTSTEER_POD_ROUTE:-0}" = "1" ]; then
  log "route to the pod network"
  if [ "$DRY_RUN" = "1" ]; then
    node_ip=198.51.100.2
    pod_cidr=10.244.0.0/24
  else
    node_ip=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
    pod_cidr=$(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}')
  fi
  run sudo ip route replace "$pod_cidr" via "$node_ip"
  export FASTSTEER_TEST_POD_NETWORK=1
fi

log "cluster tests"
run kubectl config view --minify --flatten >"$workdir/kubeconfig"
export FASTSTEER_TEST_KUBECONFIG=$workdir/kubeconfig
export FASTSTEER_TEST_NAMESPACE=$TEST_NAMESPACE
export FASTSTEER_TEST_BROKER_IMAGE=$BROKER_IMAGE
if [ -n "$expect" ]; then
  export FASTSTEER_TEST_EGRESS_EXPECT=$expect
fi
run cargo test -p faststeer-k8s --test kube_cluster --locked -- --nocapture --test-threads=1
