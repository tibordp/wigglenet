#!/bin/bash
# End-to-end test for symmetric routing (SYMMETRIC_ROUTING).
#
# Reproduces the problem it solves: a pod on one node connects to another
# node's host address with its own, non-masqueraded IPv6 address. The request
# leaves the pod's node outside the tunnel; without symmetric routing, the reply
# is pulled into the tunnel by the route to the pod's CIDR. A stateful firewall
# in the underlying network (e.g. Hetzner Cloud Firewalls) sees only one
# direction of the connection and drops the rest.
#
# kind has neither routed pod prefixes nor such a firewall, so both are
# emulated:
#   * on the Docker host, which is the nodes' default gateway, routes to each
#     node's IPv6 pod CIDR via that node, like a provider that routes each
#     node's prefix to it. (Routes on the nodes themselves would not do:
#     wigglenet summarizes peer CIDRs, and a more specific emulated route
#     would win over its tunnel route even without symmetric routing.) They
#     are removed again on exit;
#   * on every node, a rule dropping packets that arrive through the tunnel
#     from another node's host address: replies that should have come back
#     outside it.
#
# The Docker host routes need a privileged container with host networking;
# they are scoped to the cluster's pod CIDRs.
#
# The test runs with SYMMETRIC_ROUTING=0 first and expects the connections to
# fail (so the emulation is known to reproduce the problem), then with
# SYMMETRIC_ROUTING=1 and expects them to work. Pod-to-pod and host-to-pod
# connectivity are checked in both modes.
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-wigglenet-symmetric}"
CLUSTER_CONFIG="${CLUSTER_CONFIG:-testing/cluster.yaml}"
FIREWALL_BACKEND="${FIREWALL_BACKEND:-nftables}"
# FLOWTABLE=1 (nftables only) offloads established flows after one packet
FLOWTABLE="${FLOWTABLE:-0}"
TIMEOUT="${TIMEOUT:-300}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}"
CTX="kind-${CLUSTER_NAME}"
WG_IFACE="wigglenet"
NODE_PORT=30080

log() { echo -e "\033[0;32m==>\033[0m $*"; }
fail() { echo -e "\033[0;31m[FAIL]\033[0m $*"; exit 1; }
k() { kubectl --context="$CTX" "$@"; }

HOST_ROUTES=""

# host_routes <add|del>: the emulated provider routes on the Docker host
host_routes() {
    [ -n "$HOST_ROUTES" ] || return 0
    local cmd=replace
    [ "$1" = del ] && cmd=del
    docker run --rm --net=host --privileged alpine:3.22 sh -c \
        "for r in $HOST_ROUTES; do ip -6 route $cmd \${r%,*} via \${r#*,} || true; done" >/dev/null
}

cleanup() {
    if [ "${SKIP_CLEANUP:-false}" != "true" ]; then
        host_routes del || true
        kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

nodes() { k get nodes -o jsonpath='{.items[*].metadata.name}'; }
node_ip6() { k get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}' | tr ' ' '\n' | grep : | head -1; }
node_pod_cidr6() { k get node "$1" -o jsonpath='{.spec.podCIDRs[*]}' | tr ' ' '\n' | grep : | head -1; }

create_cluster() {
    log "Creating kind cluster ${CLUSTER_NAME}"
    kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
    kind create cluster --name "$CLUSTER_NAME" --image "$KIND_NODE_IMAGE" --config "$CLUSTER_CONFIG"
    docker build -q -t wigglenet . >/dev/null
    kind load docker-image wigglenet --name "$CLUSTER_NAME"
}

deploy() {
    log "Deploying wigglenet (backend ${FIREWALL_BACKEND}, flowtable ${FLOWTABLE}, MASQUERADE_IPV6=0)"
    sed 's|ghcr.io/tibordp/wigglenet:.*|wigglenet|g' ./deploy/manifest.yaml \
        | sed 's/Always/Never/g' \
        | sed "s/value: \"nftables\"/value: \"${FIREWALL_BACKEND}\"/g" \
        | k apply -f -
    # Pods keep their own IPv6 addresses, as with publicly routed pod prefixes
    k -n kube-system set env daemonset/wigglenet MASQUERADE_IPV6=0 SYMMETRIC_ROUTING=0
    if [ "$FLOWTABLE" = 1 ]; then
        k -n kube-system set env daemonset/wigglenet ENABLE_FLOWTABLE=1 \
            FLOWTABLE_DEVICES="eth0,${WG_IFACE}" FLOWTABLE_PACKET_THRESHOLD=1
    fi
    k -n kube-system rollout status daemonset/wigglenet --timeout="${TIMEOUT}s"
    k wait --for=condition=Ready nodes --all --timeout="${TIMEOUT}s"
}

set_symmetric() {
    log "Setting SYMMETRIC_ROUTING=$1"
    k -n kube-system set env daemonset/wigglenet SYMMETRIC_ROUTING="$1"
    k -n kube-system rollout status daemonset/wigglenet --timeout="${TIMEOUT}s"
    sleep 5
}

emulate_underlay() {
    log "Emulating routed pod prefixes and a stateful underlay firewall"
    local all_ips=""
    for n in $(nodes); do
        all_ips="${all_ips:+$all_ips, }$(node_ip6 "$n")"
        HOST_ROUTES="$HOST_ROUTES $(node_pod_cidr6 "$n"),$(node_ip6 "$n")"
    done
    host_routes add
    for n in $(nodes); do
        docker exec -i "$n" nft -f - <<EOF
table inet e2e-underlay
delete table inet e2e-underlay
table inet e2e-underlay {
    set node-ips { type ipv6_addr; elements = { ${all_ips} } }
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "${WG_IFACE}" ip6 saddr @node-ips counter drop comment "reply pulled into the tunnel"
    }
}
EOF
    done
}

start_pods() {
    log "Starting test pods"
    local workers=($(k get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{.items[*].metadata.name}'))
    k run client-0 --image=curlimages/curl:8.17.0 --restart=Never \
        --overrides="{\"spec\":{\"nodeName\":\"${workers[0]}\"}}" --command -- sleep 3600 >/dev/null
    k run server --image=nginx:alpine --restart=Never --overrides="{\"spec\":{\"nodeName\":\"${workers[1]}\"}}" >/dev/null
    # IPv6 NodePort, reached on a third node: the reply is forwarded by that
    # node from the backend on another one
    k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata:
  name: server
spec:
  type: NodePort
  ipFamilyPolicy: SingleStack
  ipFamilies: [IPv6]
  selector:
    run: server
  ports:
  - port: 80
    nodePort: ${NODE_PORT}
EOF
    k wait --for=condition=Ready pod/client-0 pod/server --timeout="${TIMEOUT}s" >/dev/null
    CLIENT_NODE="${workers[0]}"
    SERVER_NODE="${workers[1]}"
    NODEPORT_NODE="${workers[2]}"
}

# http_status <pod> <url>: prints the HTTP status, or 000 on failure
http_status() {
    # curl prints 000 itself when the connection fails; fall back to it only
    # if nothing was printed at all (e.g. the exec failed)
    local status
    status=$(k exec "$1" -- curl -sk -m 5 -o /dev/null -w '%{http_code}' "$2" 2>/dev/null || true)
    echo "${status:-000}"
}

# check <expect: ok|fail> <description> <pod> <url>
check() {
    local status
    status=$(http_status "$3" "$4")
    if [ "$1" = ok ] && [ "$status" != 000 ]; then
        echo "  ok   $2 (HTTP $status)"
    elif [ "$1" = fail ] && [ "$status" = 000 ]; then
        echo "  ok   $2 (fails, as expected without symmetric routing)"
    else
        fail "$2: expected $1, got HTTP $status"
    fi
}

run_checks() {
    local expect_host="$1"
    local cp=$(k get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')
    local other_worker="$SERVER_NODE"
    local server_ip6=$(k get pod server -o jsonpath='{.status.podIPs[*].ip}' | tr ' ' '\n' | grep :)

    log "Checks (pod-to-host expected: ${expect_host})"
    # Pod to another node's host address, IPv6, through TLS (multi-KB replies)
    check "$expect_host" "pod -> API server on another node's address" client-0 "https://[$(node_ip6 "$cp")]:6443/version"
    check "$expect_host" "pod -> kubelet on another node's address" client-0 "https://[$(node_ip6 "$other_worker")]:10250/healthz"
    # Forwarded replies: NodePort on a third node, backend on another one
    check "$expect_host" "pod -> NodePort on a third node" client-0 "http://[$(node_ip6 "$NODEPORT_NODE")]:${NODE_PORT}/"
    # Unaffected paths
    check ok "pod -> pod on another node" client-0 "http://[${server_ip6}]/"
    local status
    status=$(docker exec "$CLIENT_NODE" curl -s -m 5 -o /dev/null -w '%{http_code}' "http://[${server_ip6}]/" || true)
    [ "${status:-000}" != 000 ] || fail "host -> pod on another node: no response"
    echo "  ok   host -> pod on another node (HTTP $status)"
}

check_routing_state() {
    local n="$CLIENT_NODE"
    log "Routing state on ${n}"
    docker exec "$n" ip -6 rule | sed 's/^/  /'
    docker exec "$n" ip -6 route show table 24601 | sed 's/^/  table 24601: /'
    if [ "$FIREWALL_BACKEND" = nftables ]; then
        { docker exec "$n" nft list chain inet wigglenet reply-mark-pre; docker exec "$n" nft list chain inet wigglenet reply-mark-out; } | sed 's/^/  /'
    else
        docker exec "$n" ip6tables-save -t mangle | grep WIGGLENET | sed 's/^/  /'
    fi
    docker exec "$n" ip -6 rule | grep -q "lookup 24601" || fail "rule for table 24601 missing"
    [ -n "$(docker exec "$n" ip -6 route show table 24601)" ] || fail "table 24601 is empty"
    docker exec "$n" ip -6 route show table main dev "$WG_IFACE" | grep -q '::/' \
        && fail "peer pod routes still in the main table"
    true
}

check_cleaned_up() {
    local n="$CLIENT_NODE"
    docker exec "$n" ip -6 rule | grep -q "lookup 24601" && fail "rules left behind"
    [ -z "$(docker exec "$n" ip -6 route show table 24601 2>/dev/null || true)" ] \
        || fail "routes left behind in table 24601"
    if [ "$FIREWALL_BACKEND" = nftables ]; then
        docker exec "$n" nft list chain inet wigglenet reply-mark-pre >/dev/null 2>&1 \
            && fail "nftables chains left behind"
    else
        docker exec "$n" ip6tables-save -t mangle | grep -q WIGGLENET-REPLY \
            && fail "iptables chains left behind"
    fi
    echo "  ok   rules, routes and firewall chains removed"
}

main() {
    create_cluster
    deploy
    emulate_underlay
    start_pods

    run_checks fail
    set_symmetric 1
    check_routing_state
    run_checks ok

    log "Switching off again restores the old routing"
    set_symmetric 0
    check_cleaned_up
    run_checks fail

    log "All symmetric routing checks passed (${FIREWALL_BACKEND}, flowtable ${FLOWTABLE})"
}

main "$@"
