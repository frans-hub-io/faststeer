#!/usr/bin/env bash
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
. "$here/lib.sh"

CLUSTER=${FASTSTEER_KIND_CLUSTER:-faststeer-slice}
NAMESPACE=${FASTSTEER_NAMESPACE:-faststeer}
RELEASE=${FASTSTEER_RELEASE:-faststeer}
LOCAL_PORT=${FASTSTEER_LOCAL_PORT:-18080}
BROKER_IMAGE=${FASTSTEER_BROKER_IMAGE:-faststeer:slice}
SERVER_IMAGE=${FASTSTEER_SERVER_IMAGE:-faststeer-playwright-server:$PLAYWRIGHT_VERSION}
KIND_CONFIG=${FASTSTEER_KIND_CONFIG:-$here/kind-kindnet.yaml}
NODE_IMAGE=${FASTSTEER_KIND_NODE_IMAGE:-}
KEEP_CLUSTER=${FASTSTEER_KEEP_CLUSTER:-0}
DRY_RUN=${FASTSTEER_SLICE_DRY_RUN:-${FASTSTEER_DRY_RUN:-0}}
LIVE_VIEW=${FASTSTEER_LIVE_VIEW:-1}
BROWSERS=${FASTSTEER_BROWSERS:-chromium}
OUT_DIR=${FASTSTEER_OUT_DIR:-$repo/tests/kind/out}
CHART=$repo/deploy/helm/faststeer
MATRIX=$repo/tests/e2e/playwright-matrix

created_cluster=0
port_forward_pid=""
workdir=$(mktemp -d)

log() {
  printf '== %s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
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

dump_state() {
  set +e
  log "cluster state"
  kubectl -n "$NAMESPACE" get pods,leases,networkpolicies -o wide
  kubectl -n "$NAMESPACE" describe pods
  kubectl -n "$NAMESPACE" logs deploy/"$RELEASE" --tail=200
  kubectl -n "$NAMESPACE" get events --sort-by=.lastTimestamp
  dump_session_pods "$NAMESPACE"
  dump_node_capacity
}

cleanup() {
  status=$?
  set +e
  if [ -n "$port_forward_pid" ]; then
    kill "$port_forward_pid" 2>/dev/null
    wait "$port_forward_pid" 2>/dev/null
  fi
  if [ "$status" -ne 0 ] && [ "$DRY_RUN" != "1" ]; then
    dump_state
  fi
  if [ "$created_cluster" = "1" ] && [ "$KEEP_CLUSTER" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    kind delete cluster --name "$CLUSTER"
  fi
  rm -rf "$workdir"
  exit "$status"
}
trap cleanup EXIT

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

if [ "$DRY_RUN" = "1" ]; then
  log "dry run: commands are printed, not executed"
else
  for tool in docker kind kubectl helm node npm sha256sum; do
    need "$tool"
  done
fi

log "images"
if [ "$DRY_RUN" != "1" ]; then
  for image in "$BROKER_IMAGE" "$SERVER_IMAGE"; do
    docker image inspect "$image" >/dev/null 2>&1 || die "image $image is not built locally"
  done
fi

log "kind cluster $CLUSTER${NODE_IMAGE:+ ($NODE_IMAGE)}"
if [ "$DRY_RUN" = "1" ] || ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  if [ -n "$NODE_IMAGE" ]; then
    run kind create cluster --name "$CLUSTER" --config "$KIND_CONFIG" --image "$NODE_IMAGE" --wait 120s
  else
    run kind create cluster --name "$CLUSTER" --config "$KIND_CONFIG" --wait 120s
  fi
  created_cluster=1
fi
run kubectl config use-context "kind-$CLUSTER"
run kubectl wait --for=condition=Ready node --all --timeout=120s

for image in "$BROKER_IMAGE" "$SERVER_IMAGE"; do
  run kind load docker-image "$image" --name "$CLUSTER"
done
if [ "$DRY_RUN" = "1" ]; then
  printf 'dry-run: crictl pull on every node of %s: %s\n' "$CLUSTER" "$PLAYWRIGHT_IMAGE"
else
  for node in $(kind get nodes --name "$CLUSTER"); do
    bash "$repo/.github/scripts/retry.sh" docker exec "$node" crictl pull "$PLAYWRIGHT_IMAGE"
  done
fi

log "token"
token="fst_$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
hash=$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)
printf 'slice:admin:sha256:%s\n' "$hash" > "$workdir/tokens"
run kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | run kubectl apply -f -
run kubectl -n "$NAMESPACE" create secret generic faststeer-slice-tokens \
  --from-file=tokens="$workdir/tokens" --dry-run=client -o yaml | run kubectl apply -f -

live_view=false
if [ "$LIVE_VIEW" = "1" ]; then
  live_view=true
fi
{
  printf 'config:\n  playwright:\n    liveView: %s\n    versions:\n' "$live_view"
  printf '      - minor: "%s"\n        image: %s\n        serverImage: %s\n' "$PLAYWRIGHT_MINOR" "$PLAYWRIGHT_IMAGE" "$SERVER_IMAGE"
  printf '        browsers: [chromium, firefox, webkit]\n        channels: [chromium, chromium-headless-shell]\n        runAsUser: 1001\n'
} > "$workdir/version-values.yaml"
if [ "$DRY_RUN" = "1" ]; then
  cat "$workdir/version-values.yaml"
fi

log "helm install (Playwright $PLAYWRIGHT_VERSION, live view $live_view)"
run helm upgrade --install "$RELEASE" "$CHART" \
  --namespace "$NAMESPACE" \
  --values "$here/slice-values.yaml" \
  --values "$workdir/version-values.yaml" \
  --set-string "image.repository=${BROKER_IMAGE%%:*}" \
  --set-string "image.tag=${BROKER_IMAGE##*:}" \
  --wait --timeout 180s
run kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE" --timeout=120s

log "port-forward to 127.0.0.1:$LOCAL_PORT"
if [ "$DRY_RUN" != "1" ]; then
  kubectl -n "$NAMESPACE" port-forward "svc/$RELEASE" "$LOCAL_PORT:8080" >"$workdir/port-forward.log" 2>&1 &
  port_forward_pid=$!
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null --max-time 2 -H "Authorization: Bearer $token" "http://127.0.0.1:$LOCAL_PORT/api/v1/info"; then
      break
    fi
    kill -0 "$port_forward_pid" 2>/dev/null || die "port-forward exited: $(cat "$workdir/port-forward.log")"
    sleep 1
  done
  curl -fsS -o /dev/null --max-time 5 -H "Authorization: Bearer $token" "http://127.0.0.1:$LOCAL_PORT/api/v1/info" \
    || die "broker did not answer /api/v1/info with the static token"
fi

log "client dependencies"
run npm ci --prefix "$MATRIX" --ignore-scripts --no-audit --no-fund

log "slice"
mkdir -p "$OUT_DIR"
run env \
  FASTSTEER_URL="http://127.0.0.1:$LOCAL_PORT" \
  FASTSTEER_TOKEN="$token" \
  FASTSTEER_TEAM=web \
  FASTSTEER_SESSIONS_NAMESPACE="$NAMESPACE" \
  FASTSTEER_EXPECT_MINOR="$PLAYWRIGHT_MINOR" \
  FASTSTEER_EXPECT_LIVE_VIEW="$LIVE_VIEW" \
  FASTSTEER_BROWSERS="$BROWSERS" \
  FASTSTEER_POD_GONE_SECONDS=5 \
  FASTSTEER_OUT_DIR="$OUT_DIR" \
  node "$MATRIX/slice.mjs"

if [ "$DRY_RUN" = "1" ]; then
  log "dry run complete"
else
  log "slice passed"
fi
