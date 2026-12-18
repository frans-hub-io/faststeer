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
SERVER_IMAGE=${FASTSTEER_SERVER_IMAGE:-faststeer-playwright-server:$PLAYWRIGHT_VERSION}
SUITES=${FASTSTEER_SUITES:-playwright clients security fastproof}
KYVERNO=${FASTSTEER_KYVERNO:-0}
LIVE_VIEW=${FASTSTEER_LIVE_VIEW:-1}
BROWSERS=${FASTSTEER_BROWSERS:-chromium firefox webkit}
WARM_POOL=${FASTSTEER_WARM_POOL:-}
SESSION_REQUESTS=${FASTSTEER_SESSION_REQUESTS:-cpu=100m,memory=256Mi}
FIXTURE=faststeer-fastproof-fixture
FIXTURE_PORT=${FASTSTEER_FIXTURE_LOCAL_PORT:-18090}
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
  dump_session_pods "$SESSIONS_NAMESPACE"
  dump_node_capacity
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
  calico)
    ensure_cluster "$CLUSTER" "$here/kind-calico.yaml"
    install_calico "$here/calico-values.yaml"
    verify=required
    ;;
  kindnet)
    ensure_cluster "$CLUSTER" "$here/kind-kindnet.yaml"
    verify=${FASTSTEER_EGRESS_VERIFY:-off}
    ;;
  *) die "FASTSTEER_CNI must be cilium, calico or kindnet" ;;
esac
run kubectl wait --for=condition=Ready node --all --timeout=120s

if [ "$KYVERNO" = "1" ]; then
  log "Kyverno with the restricted Pod Security Standard and sample policies"
  install_kyverno "$here/kyverno-values.yaml" "$here/kyverno-policies-values.yaml" "$here/kyverno"
fi

log "images"
for image in "$BROKER_IMAGE" "$SERVER_IMAGE"; do
  run kind load docker-image "$image" --name "$CLUSTER"
done
crictl_pull "$CLUSTER" "$PLAYWRIGHT_IMAGE" "$CDP_IMAGE" "$BUSYBOX_IMAGE"

log "token"
token="fst_$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
hash=$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)
printf 'e2e:admin:sha256:%s\n' "$hash" > "$workdir/tokens"
fastproof_token="fp_$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s' "$fastproof_token" > "$workdir/fastproof-token"
run kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | run kubectl apply -f -
if [ "$KYVERNO" = "1" ]; then
  run kubectl label namespace "$NAMESPACE" --overwrite \
    pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest
  wait_policy_enforced "$NAMESPACE"
fi
run kubectl -n "$NAMESPACE" create secret generic faststeer-e2e-tokens \
  --from-file=tokens="$workdir/tokens" --dry-run=client -o yaml | run kubectl apply -f -
run kubectl -n "$NAMESPACE" create secret generic faststeer-e2e-fastproof \
  --from-file=token="$workdir/fastproof-token" --dry-run=client -o yaml | run kubectl apply -f -

log "FastProof fixture"
run kubectl -n "$NAMESPACE" create configmap "$FIXTURE" \
  --from-file=server.mjs="$REPO/tests/e2e/fastproof-fixture/server.mjs" --dry-run=client -o yaml | run kubectl apply -f -
cat > "$workdir/fixture.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $FIXTURE
  namespace: $NAMESPACE
  labels:
    app.kubernetes.io/name: $FIXTURE
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext:
    runAsNonRoot: true
    runAsUser: 1001
    runAsGroup: 1001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: fixture
      image: $PLAYWRIGHT_IMAGE
      imagePullPolicy: IfNotPresent
      command: ["node", "/fixture/server.mjs"]
      env:
        - name: FIXTURE_TOKEN_FILE
          value: /token/token
        - name: PORT
          value: "8080"
      ports:
        - name: http
          containerPort: 8080
      readinessProbe:
        httpGet:
          path: /healthz
          port: 8080
        periodSeconds: 2
      resources:
        requests:
          cpu: 10m
          memory: 64Mi
        limits:
          cpu: 200m
          memory: 128Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      volumeMounts:
        - name: code
          mountPath: /fixture
          readOnly: true
        - name: token
          mountPath: /token
          readOnly: true
  volumes:
    - name: code
      configMap:
        name: $FIXTURE
    - name: token
      secret:
        secretName: faststeer-e2e-fastproof
---
apiVersion: v1
kind: Service
metadata:
  name: $FIXTURE
  namespace: $NAMESPACE
spec:
  selector:
    app.kubernetes.io/name: $FIXTURE
  ports:
    - name: http
      port: 8080
      targetPort: 8080
YAML
run kubectl apply -f "$workdir/fixture.yaml"
run kubectl -n "$NAMESPACE" wait --for=condition=Ready "pod/$FIXTURE" --timeout=180s

live_view=false
if [ "$LIVE_VIEW" = "1" ]; then
  live_view=true
fi
{
  printf 'config:\n  playwright:\n    liveView: %s\n    versions:\n' "$live_view"
  printf '      - minor: "%s"\n        image: %s\n        serverImage: %s\n' "$PLAYWRIGHT_MINOR" "$PLAYWRIGHT_IMAGE" "$SERVER_IMAGE"
  printf '        browsers: [chromium, firefox, webkit]\n        channels: [chromium, chromium-headless-shell]\n        runAsUser: 1001\n'
  printf '  defaults:\n    resources:\n      requests:\n'
  for entry in ${SESSION_REQUESTS//,/ }; do
    printf '        %s: %s\n' "${entry%%=*}" "${entry##*=}"
  done
  if [ -n "$WARM_POOL" ]; then
    printf '    warmPool:\n'
    for entry in ${WARM_POOL//,/ }; do
      printf '      %s: %s\n' "${entry%%=*}" "${entry##*=}"
    done
  fi
} > "$workdir/run-values.yaml"
if [ "$DRY_RUN" = "1" ]; then
  cat "$workdir/run-values.yaml"
fi

log "helm install"
run helm upgrade --install "$RELEASE" "$CHART" \
  --namespace "$NAMESPACE" \
  --values "$here/e2e-values.yaml" \
  --values "$workdir/run-values.yaml" \
  --set-string "image.repository=${BROKER_IMAGE%%:*}" \
  --set-string "image.tag=${BROKER_IMAGE##*:}" \
  --set-string "config.egress.verify=$verify" \
  --set-string "fastproof.url=http://$FIXTURE.$NAMESPACE.svc.cluster.local:8080" \
  --set "config.fastproof.allowInsecure=true" \
  --wait --timeout 300s
run kubectl -n "$NAMESPACE" rollout status deploy/"$RELEASE" --timeout=180s
run kubectl -n "$SESSIONS_NAMESPACE" rollout status ds/"$RELEASE-prepull" --timeout=240s

log "port-forwards"
forward "svc/$RELEASE" "$PORT" 8080
forward "svc/$RELEASE" 19090 9090
forward "svc/$FIXTURE" "$FIXTURE_PORT" 8080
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
export FASTSTEER_LIVE_VIEW=$LIVE_VIEW
export FASTSTEER_EXPECT_LIVE_VIEW=$LIVE_VIEW
export FASTSTEER_EXPECT_MINOR=$PLAYWRIGHT_MINOR
export FASTSTEER_BROWSERS=$BROWSERS
export FASTSTEER_POD_GONE_SECONDS=${FASTSTEER_POD_GONE_SECONDS:-10}
export FASTSTEER_FASTPROOF_FIXTURE_URL="http://127.0.0.1:$FIXTURE_PORT"
export FASTSTEER_FASTPROOF_TOKEN=$fastproof_token
export FASTSTEER_FASTPROOF_PROJECT=e2e

status=0
for suite in $SUITES; do
  case "$suite" in
    playwright) script=$REPO/tests/e2e/playwright-matrix/run.sh ;;
    clients) script=$REPO/tests/e2e/cdp-clients/run.sh ;;
    security) script=$REPO/tests/e2e/security/run.sh ;;
    fastproof) script=$REPO/tests/e2e/fastproof-fixture/run.sh ;;
    *) die "unknown suite $suite" ;;
  esac
  log "suite $suite"
  if [ "$DRY_RUN" = "1" ]; then
    printf 'dry-run: bash %s\n' "$script"
    continue
  fi
  suite_status=0
  bash "$script" 2>&1 | tee "$OUT_DIR/$suite.tap" || suite_status=${PIPESTATUS[0]}
  summarize "$OUT_DIR/$suite.tap" "$suite_status" || status=1
done
exit "$status"
