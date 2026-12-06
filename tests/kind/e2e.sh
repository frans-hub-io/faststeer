#!/usr/bin/env bash
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH='' cd -- "$here/../.." && pwd)
export REPO
. "$here/lib.sh"

CNI=${FASTSTEER_CNI:-cilium}
CLUSTER=${FASTSTEER_KIND_CLUSTER:-faststeer-e2e}
NAMESPACE=${FASTSTEER_NAMESPACE:-faststeer}
SESSIONS_NAMESPACE=${FASTSTEER_SESSIONS_NAMESPACE:-faststeer-sessions}
RELEASE=${FASTSTEER_RELEASE:-faststeer}
BROKER_IMAGE=${FASTSTEER_BROKER_IMAGE:-faststeer:e2e}
SERVER_IMAGE=${FASTSTEER_SERVER_IMAGE:-faststeer-playwright-server:1.65.1}
SUITES=${FASTSTEER_SUITES:-clients security}
KEEP_CLUSTER=${FASTSTEER_KEEP_CLUSTER:-0}
OUT_DIR=${FASTSTEER_OUT_DIR:-$REPO/tests/kind/out}
PORT=${FASTSTEER_LOCAL_PORT:-18080}
CHART=$REPO/deploy/helm/faststeer
workdir=$(mktemp -d)
CREATED_CLUSTER=0
forward_pids=()

dump_state() {
  set +e
  log "cluster state"
  kubectl get pods -A -o wide
  kubectl -n "$NAMESPACE" describe pods
  kubectl -n "$NAMESPACE" logs -l app.kubernetes.io/component=broker --tail=300 --prefix
  kubectl -n "$SESSIONS_NAMESPACE" get pods,leases,networkpolicies,daemonsets -o wide
  kubectl -n "$SESSIONS_NAMESPACE" get events --sort-by=.lastTimestamp
}

cleanup() {
  status=$?
  set +e
  for pid in "${forward_pids[@]}"; do
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [ "$status" -ne 0 ] && [ "$DRY_RUN" != "1" ]; then
    dump_state
  fi
  if [ "$CREATED_CLUSTER" = "1" ] && [ "$KEEP_CLUSTER" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    kind delete cluster --name "$CLUSTER"
  fi
  rm -rf "$workdir"
  exit "$status"
}
trap cleanup EXIT

forward() {
  local target=$1 local_port=$2 remote_port=$3
  if [ "$DRY_RUN" = "1" ]; then
    printf 'dry-run: kubectl port-forward %s %s:%s\n' "$target" "$local_port" "$remote_port"
    return 0
  fi
  kubectl -n "$NAMESPACE" port-forward "$target" "$local_port:$remote_port" >"$workdir/forward-$local_port.log" 2>&1 &
  forward_pids+=("$!")
}

wait_http() {
  local url=$1 token=$2
  [ "$DRY_RUN" = "1" ] && return 0
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null --max-time 2 -H "Authorization: Bearer $token" "$url"; then
      return 0
    fi
    sleep 1
  done
  die "$url did not answer"
}

if [ "$DRY_RUN" = "1" ]; then
  log "dry run: commands are printed, not executed"
else
  for tool in docker kind kubectl helm node npm python3 sha256sum curl; do
    need "$tool"
  done
  for image in "$BROKER_IMAGE" "$SERVER_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 || die "image $image is not built locally"
  done
fi

log "kind cluster $CLUSTER ($CNI)"
case "$CNI" in
  cilium)
    ensure_cluster "$CLUSTER" "$here/kind-cilium.yaml"
    install_cilium "$here/cilium-values.yaml"
    verify=required
    ;;
  kindnet)
    ensure_cluster "$CLUSTER" "$here/kind-kindnet.yaml"
    verify=${FASTSTEER_EGRESS_VERIFY:-off}
    ;;
  *) die "FASTSTEER_CNI must be cilium or kindnet" ;;
esac
run kubectl wait --for=condition=Ready node --all --timeout=120s

log "images"
for image in "$BROKER_IMAGE" "$SERVER_IMAGE"; do
  run kind load docker-image "$image" --name "$CLUSTER"
done
crictl_pull "$CLUSTER" "$PLAYWRIGHT_IMAGE" "$CDP_IMAGE" "$BUSYBOX_IMAGE"

log "token"
token="fst_$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
hash=$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)
printf 'e2e:admin:sha256:%s\n' "$hash" > "$workdir/tokens"
run kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | run kubectl apply -f -
run kubectl -n "$NAMESPACE" create secret generic faststeer-e2e-tokens \
  --from-file=tokens="$workdir/tokens" --dry-run=client -o yaml | run kubectl apply -f -

log "helm install"
run helm upgrade --install "$RELEASE" "$CHART" \
  --namespace "$NAMESPACE" \
  --values "$here/e2e-values.yaml" \
  --set-string "image.repository=${BROKER_IMAGE%%:*}" \
  --set-string "image.tag=${BROKER_IMAGE##*:}" \
  --set-string "config.egress.verify=$verify" \
  --wait --timeout 300s
run kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE" --timeout=180s
run kubectl -n "$SESSIONS_NAMESPACE" rollout status ds/"$RELEASE-prepull" --timeout=240s

log "port-forwards"
forward "svc/$RELEASE" "$PORT" 8080
forward "svc/$RELEASE" 19090 9090
replica_urls=""
index=1
if [ "$DRY_RUN" = "1" ]; then
  pods="$RELEASE-0 $RELEASE-1"
else
  pods=$(kubectl -n "$NAMESPACE" get pods -l app.kubernetes.io/component=broker -o jsonpath='{.items[*].metadata.name}')
fi
for pod in $pods; do
  replica_port=$((PORT + index))
  forward "pod/$pod" "$replica_port" 8080
  replica_urls="${replica_urls:+$replica_urls,}http://127.0.0.1:$replica_port"
  index=$((index + 1))
done
wait_http "http://127.0.0.1:$PORT/api/v1/info" "$token"
for url in ${replica_urls//,/ }; do
  wait_http "$url/api/v1/info" "$token"
done

mkdir -p "$OUT_DIR"
export FASTSTEER_URL="http://127.0.0.1:$PORT"
export FASTSTEER_REPLICA_URLS="$replica_urls"
export FASTSTEER_METRICS_URL="http://127.0.0.1:19090"
export FASTSTEER_TOKEN="$token"
export FASTSTEER_TEAM=web
export FASTSTEER_LOCKED_TEAM=locked
export FASTSTEER_WIDE_TEAM=wide
export FASTSTEER_NAMESPACE="$NAMESPACE"
export FASTSTEER_SESSIONS_NAMESPACE="$SESSIONS_NAMESPACE"
export FASTSTEER_RELEASE="$RELEASE"
export FASTSTEER_OUT_DIR="$OUT_DIR"
egress_enforced=0
if [ "$verify" = "required" ]; then
  egress_enforced=1
fi
export FASTSTEER_EGRESS_ENFORCED=$egress_enforced

status=0
for suite in $SUITES; do
  case "$suite" in
    clients) script=$REPO/tests/e2e/cdp-clients/run.sh ;;
    security) script=$REPO/tests/e2e/security/run.sh ;;
    *) die "unknown suite $suite" ;;
  esac
  log "suite $suite"
  if [ "$DRY_RUN" = "1" ]; then
    printf 'dry-run: bash %s\n' "$script"
    continue
  fi
  if bash "$script" 2>&1 | tee "$OUT_DIR/$suite.tap"; then
    :
  fi
  summarize "$OUT_DIR/$suite.tap" || status=1
done
exit "$status"
