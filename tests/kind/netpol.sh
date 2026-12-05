#!/usr/bin/env bash
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH='' cd -- "$here/../.." && pwd)
export REPO
. "$here/lib.sh"

CLUSTER=${FASTSTEER_KIND_CLUSTER:-faststeer-netpol}
CNI=${FASTSTEER_CNI:-cilium}
FQDN=${FASTSTEER_NETPOL_FQDN:-1}
KEEP_CLUSTER=${FASTSTEER_KEEP_CLUSTER:-0}
RELEASE=fs
REL_NS=faststeer
SESS_NS=faststeer-sessions
TOOLS_NS=tools
PUBLIC_HOST=${FASTSTEER_NETPOL_PUBLIC_HOST:-example.com}
OTHER_HOST=${FASTSTEER_NETPOL_OTHER_HOST:-iana.org}
CHART=$REPO/deploy/helm/faststeer
workdir=$(mktemp -d)
CREATED_CLUSTER=0
failures=0

cleanup() {
  status=$?
  set +e
  if [ "$CREATED_CLUSTER" = "1" ] && [ "$KEEP_CLUSTER" != "1" ]; then
    kind delete cluster --name "$CLUSTER"
  fi
  rm -rf "$workdir"
  exit "$status"
}
trap cleanup EXIT

report() {
  if [ "$1" = "0" ]; then
    printf 'ok - %s\n' "$2"
  else
    printf 'not ok - %s\n' "$2"
    failures=$((failures + 1))
  fi
}

probe() {
  kubectl exec -n "$1" "$2" -- /bin/busybox nc -w 3 "$3" "$4" </dev/null >/dev/null 2>&1
}

expect_open() {
  local ns=$1 pod=$2 host=$3 port=$4 name=$5
  for _ in $(seq 1 10); do
    if probe "$ns" "$pod" "$host" "$port"; then
      report 0 "$name"
      return 0
    fi
    sleep 2
  done
  report 1 "$name"
}

expect_blocked() {
  local ns=$1 pod=$2 host=$3 port=$4 name=$5
  if probe "$ns" "$pod" "$host" "$port"; then
    report 1 "$name"
  else
    report 0 "$name"
  fi
}

fixture() {
  local ns=$1 name=$2 port=$3 labels=$4
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $ns
  labels: {$labels}
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: c
      image: $BUSYBOX_IMAGE
      command: ["/bin/busybox", "httpd", "-f", "-p", "$port", "-h", "/tmp"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
EOF
}

pod_ip() {
  kubectl get pod -n "$1" "$2" -o jsonpath='{.status.podIP}'
}

for tool in docker kind kubectl helm; do
  need "$tool"
done

log "cluster $CLUSTER ($CNI)"
case "$CNI" in
  cilium)
    ensure_cluster "$CLUSTER" "$here/kind-cilium.yaml"
    install_cilium "$here/cilium-values.yaml"
    ;;
  kindnet)
    ensure_cluster "$CLUSTER" "$here/kind-kindnet.yaml"
    FQDN=0
    ;;
  *) die "FASTSTEER_CNI must be cilium or kindnet" ;;
esac
crictl_pull "$CLUSTER" "$BUSYBOX_IMAGE"

log "namespaces and fixtures"
for ns in "$REL_NS" "$SESS_NS" "$TOOLS_NS"; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
session_labels() {
  printf 'faststeer.franshub.io/session: "true", faststeer.franshub.io/instance: "%s", faststeer.franshub.io/team: "%s"' "$RELEASE" "$1"
}
fixture "$SESS_NS" victim 8080 'app: victim'
fixture "$SESS_NS" control 8080 'app: control'
fixture "$TOOLS_NS" mock-api 8080 'app: mock-api'
fixture "$TOOLS_NS" other-api 8080 'app: other-api'
fixture "$TOOLS_NS" stranger 8080 'app: stranger'
fixture "$REL_NS" broker 8080 "app.kubernetes.io/name: faststeer, app.kubernetes.io/instance: $RELEASE, app.kubernetes.io/component: broker"
fixture "$SESS_NS" web-1 3000 "$(session_labels web)"
fixture "$SESS_NS" web-2 3000 "$(session_labels web)"
fixture "$SESS_NS" locked-1 3000 "$(session_labels locked)"
fixture "$SESS_NS" unclaimed-1 3000 "faststeer.franshub.io/session: \"true\", faststeer.franshub.io/instance: \"$RELEASE\""
if [ "$FQDN" = "1" ]; then
  fixture "$SESS_NS" names-1 3000 "$(session_labels names)"
fi
kubectl wait --for=condition=Ready pod --all -n "$SESS_NS" --timeout=180s >/dev/null
kubectl wait --for=condition=Ready pod --all -n "$TOOLS_NS" --timeout=180s >/dev/null
kubectl wait --for=condition=Ready pod --all -n "$REL_NS" --timeout=180s >/dev/null
kubectl expose pod victim -n "$SESS_NS" --port 8080 --name victim >/dev/null

victim_ip=$(pod_ip "$SESS_NS" victim)
victim_svc=$(kubectl get svc -n "$SESS_NS" victim -o jsonpath='{.spec.clusterIP}')
mock_ip=$(pod_ip "$TOOLS_NS" mock-api)
other_ip=$(pod_ip "$TOOLS_NS" other-api)
web2_ip=$(pod_ip "$SESS_NS" web-2)
web1_ip=$(pod_ip "$SESS_NS" web-1)
locked_ip=$(pod_ip "$SESS_NS" locked-1)
node_ip=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
api_ip=$(kubectl get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')
dns_ip=$(kubectl get pod -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')
public_ip=$(getent ahostsv4 "$PUBLIC_HOST" | awk 'NR==1 {print $1}')
[ -n "$public_ip" ] || die "cannot resolve $PUBLIC_HOST on the runner"

log "render the chart policies"
cat > "$workdir/values.yaml" <<EOF
config:
  server:
    publicUrl: https://faststeer.example.com
sessions:
  namespace: $SESS_NS
networkPolicy:
  cilium:
    enabled: $([ "$FQDN" = "1" ] && echo true || echo false)
tokens:
  existingSecret: unused
teams:
  - name: web
    egress:
      internet: true
  - name: locked
    egress:
      internet: false
      allow:
        - cidr: $public_ip/32
          ports: [443]
        - namespace: $TOOLS_NS
          podSelector:
            app: mock-api
          ports: [8080]
EOF
if [ "$FQDN" = "1" ]; then
  cat >> "$workdir/values.yaml" <<EOF
  - name: names
    egress:
      internet: false
      allow:
        - fqdn: $PUBLIC_HOST
          ports: [443]
EOF
fi
show=(--show-only templates/networkpolicy.yaml --show-only templates/networkpolicy-teams.yaml)
if [ "$FQDN" = "1" ]; then
  show+=(--show-only templates/ciliumnetworkpolicy.yaml)
fi
helm template "$RELEASE" "$CHART" --kube-version 1.36.0 --namespace "$REL_NS" --values "$workdir/values.yaml" "${show[@]}" > "$workdir/policies.yaml"
kubectl apply -f "$workdir/policies.yaml"
sleep 15

log "reachability controls"
expect_open "$SESS_NS" control "$victim_ip" 8080 "control pod reaches the victim pod"
expect_open "$SESS_NS" control "$mock_ip" 8080 "control pod reaches the mock API"

log "ingress to session pods"
expect_open "$REL_NS" broker "$web1_ip" 3000 "broker pods reach a session pod"
expect_blocked "$TOOLS_NS" stranger "$web1_ip" 3000 "a pod of another namespace cannot reach a session pod"
expect_blocked "$SESS_NS" control "$web1_ip" 3000 "a non-broker pod of the sessions namespace cannot reach a session pod"
expect_blocked "$SESS_NS" web-2 "$web1_ip" 3000 "a session pod cannot reach another session pod"
expect_blocked "$SESS_NS" web-1 "$locked_ip" 3000 "a session pod cannot reach a session pod of another team"

log "team web: internet yes, cluster no"
expect_open "$SESS_NS" web-1 "$public_ip" 443 "web reaches a public address"
expect_open "$SESS_NS" web-1 "$PUBLIC_HOST" 443 "web resolves a public name and reaches it"
expect_blocked "$SESS_NS" web-1 "$victim_ip" 8080 "web cannot reach a pod in the sessions namespace"
expect_blocked "$SESS_NS" web-1 "$victim_svc" 8080 "web cannot reach a ClusterIP Service in the sessions namespace"
expect_blocked "$SESS_NS" web-1 "$mock_ip" 8080 "web cannot reach a pod in another namespace"
expect_blocked "$SESS_NS" web-1 "$web2_ip" 3000 "web cannot reach another session pod"
expect_blocked "$SESS_NS" web-1 "$node_ip" 10250 "web cannot reach the kubelet port of a node"
expect_blocked "$SESS_NS" web-1 "$api_ip" 443 "web cannot reach the Kubernetes API Service"
expect_blocked "$SESS_NS" web-1 "$dns_ip" 9153 "web cannot reach CoreDNS metrics"
expect_blocked "$SESS_NS" web-1 169.254.169.254 80 "web cannot reach the metadata address"

log "team locked: no internet, CIDR and selector allow-lists"
expect_open "$SESS_NS" locked-1 "$public_ip" 443 "locked reaches its allowed CIDR on its allowed port"
expect_blocked "$SESS_NS" locked-1 "$public_ip" 80 "locked cannot reach its allowed CIDR on another port"
expect_blocked "$SESS_NS" locked-1 9.9.9.9 443 "locked cannot reach other public addresses"
expect_open "$SESS_NS" locked-1 "$mock_ip" 8080 "locked reaches the pod its selector allows"
expect_blocked "$SESS_NS" locked-1 "$other_ip" 8080 "locked cannot reach a pod in the same namespace its selector does not match"
expect_blocked "$SESS_NS" locked-1 "$victim_ip" 8080 "locked cannot reach the victim pod"
expect_blocked "$SESS_NS" locked-1 "$api_ip" 443 "locked cannot reach the Kubernetes API Service"

log "unclaimed session pods"
expect_blocked "$SESS_NS" unclaimed-1 "$public_ip" 443 "a session pod without a team has no internet"
expect_blocked "$SESS_NS" unclaimed-1 "$mock_ip" 8080 "a session pod without a team has no cluster access"

if [ "$FQDN" = "1" ]; then
  log "team names: FQDN allow-list through Cilium"
  expect_open "$SESS_NS" names-1 "$PUBLIC_HOST" 443 "names reaches its allowed name"
  expect_blocked "$SESS_NS" names-1 "$OTHER_HOST" 443 "names cannot reach a name that is not allowed"
  expect_blocked "$SESS_NS" names-1 9.9.9.9 443 "names cannot reach an address by number"
  expect_blocked "$SESS_NS" names-1 "$mock_ip" 8080 "names cannot reach cluster pods"
fi

if [ "$failures" -gt 0 ]; then
  printf '== %s checks failed\n' "$failures"
  kubectl get networkpolicies,ciliumnetworkpolicies -A 2>/dev/null || kubectl get networkpolicies -A
  exit 1
fi
printf '== all network policy checks passed\n'
