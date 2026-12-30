#!/usr/bin/env bash
# Faults that a real multi-machine test found, on one host:
#   1. A cloud firewall drops TCP to the servers. The client must still choose the nearer server.
#   2. The path to the servers has an MTU of 1460, but the first link of the client has 1500. The
#      default tunnel MTU must fit the path, with no fragments.
#   3. An idle tunnel must not be declared dead. Then a server stops, and the client must move.
#
#   oxide-cli --1500-- oxide-net (router, control plane) --1460, 80 ms-- oxide-far  (id "a-far")
#                                                        \--1460, 5 ms--- oxide-near (id "z-near")
#
# The far server has the first id, so a client that cannot measure the delay chooses it.
# Takes approximately 9 minutes. Env: IDLE_SECS=300 BIN=target/debug.
#
# Requires root.  Run:  sudo bash scripts/netns-path-test.sh
set -euo pipefail

CLI=oxide-cli NET=oxide-net FAR=oxide-far NEAR=oxide-near
DIR=$(mktemp -d)
IDLE_SECS=${IDLE_SECS:-300}
PIDS=()

cleanup() {
    set +e
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for ns in $CLI $NET $FAR $NEAR; do ip netns del "$ns" 2>/dev/null; done
    rm -rf "$DIR"
}
trap cleanup EXIT

if [ -z "${OXIDE_SKIP_BUILD:-}" ]; then
    echo "== building =="
    ( . "$HOME/.cargo/env" 2>/dev/null; cargo build -p oxide-serverd -p oxide-client -p oxide-control-plane )
fi
BIN=$(realpath "${BIN:-target/debug}")

for ns in $CLI $NET $FAR $NEAR; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"; ip -n "$ns" link set lo up
done
link() { # <ns> <subnet> <mtu> <delay>
    local ns=$1 net=$2 mtu=$3 delay=$4 dev=to-${1#oxide-}
    ip link add eth0 netns "$ns" type veth peer name "$dev" netns $NET
    ip -n "$ns" addr add "$net.2/24" dev eth0; ip -n $NET addr add "$net.1/24" dev "$dev"
    ip -n "$ns" link set eth0 mtu "$mtu" gso_max_segs 1 up
    ip -n $NET link set "$dev" mtu "$mtu" gso_max_segs 1 up
    ip -n "$ns" route add default via "$net.1"
    [ "$delay" = 0 ] || ip netns exec $NET tc qdisc add dev "$dev" root netem delay "$delay"
}
link $CLI 10.70.0 1500 0
link $FAR 10.71.0 1460 80ms
link $NEAR 10.72.0 1460 5ms
ip netns exec $NET sysctl -qw net.ipv4.ip_forward=1
for ns in $FAR $NEAR; do # as a cloud firewall that permits only the UDP port
    ip netns exec "$ns" nft 'add table inet fw; add chain inet fw in { type filter hook input priority 0; }; add rule inet fw in tcp flags & (syn | ack) == syn drop'
done

export OXIDE_ADMIN_TOKEN=netns-path-test-token-0123456789abcdef
ip netns exec $NET env RUST_LOG=warn "$BIN/oxide-control-plane" --db "$DIR/cp.db" serve \
    --listen 0.0.0.0:8080 >"$DIR/cp.log" 2>&1 &
PIDS+=($!)
sleep 1

declare -A SERVER
server() { # <ns> <subnet> <id>
    ip netns exec "$1" "$BIN/oxide-serverd" provision --control-plane "http://$2.1:8080" --id "$3" \
        --endpoint "$2.2:51820" --cidr 10.8.0.0/24 --out "$DIR/$3.toml" >/dev/null
    ip netns exec "$1" env RUST_LOG=warn "$BIN/oxide-serverd" up --config "$DIR/$3.toml" \
        >"$DIR/$3.log" 2>&1 &
    SERVER[$3]=$!
    PIDS+=($!)
}
server $FAR 10.71.0 a-far
server $NEAR 10.72.0 z-near
sleep 2

URL=http://10.70.0.1:8080
ACCT=$(ip netns exec $CLI "$BIN/oxide-client" account --control-plane $URL | tr -dc '0-9')
ip netns exec $CLI env RUST_LOG=info "$BIN/oxide-client" connect --control-plane $URL \
    --account "$ACCT" --key-file "$DIR/device.key" --keep-system-dns >"$DIR/cli.log" 2>&1 &
CLI_PID=$!
PIDS+=($CLI_PID)

RC=0
result() { if [ "$1" = 0 ]; then echo "  PASS  $2"; else echo "  FAIL  $2"; RC=1; fi; }
log() { sed 's/\x1b\[[0-9;]*m//g' "$DIR/cli.log"; }
selected() { log | grep -oE 'selected server server=[a-z-]+' | tail -1 | cut -d= -f2; }
through() { ip netns exec $CLI ping -c 1 -W 2 -q 10.8.0.1 >/dev/null 2>&1; }
wait_through() { local i; for i in $(seq "$1"); do through && return 0; sleep 1; done; return 1; }
mtu_of() { ip -n "$1" -o link show oxide0 | grep -oE 'mtu [0-9]+' | cut -d' ' -f2; }
# IPv4 fragments that the namespaces made or received.
fragments() {
    local ns total=0 n
    for ns in $CLI $NET $FAR $NEAR; do
        n=$(ip netns exec "$ns" awk '/^Ip:/ { if (!h) { for (i=1;i<=NF;i++) c[$i]=i; h=1 } else print $c["FragCreates"] + $c["ReasmReqds"] }' /proc/net/snmp)
        total=$((total + n))
    done
    echo $total
}

echo "== selection behind a firewall that drops TCP"
wait_through 60 || true
result "$([ "$(selected)" = z-near ]; echo $?)" "the client chose the nearer server (chose: $(selected))"

echo "== default MTU on a path of 1460"
M=$(mtu_of $CLI)
echo "  tunnel MTU: client $M, server $(mtu_of $NEAR)"
result "$([ "$M" -le 1400 ]; echo $?)" "the client MTU fits the path"
result "$([ "$(mtu_of $NEAR)" -le 1400 ]; echo $?)" "the server MTU fits the path"
# The largest packet that both ends send as one. Above that, the inner packet fragments in the
# tunnel, and the counters cannot tell this from a fragment on the path.
S=$(mtu_of $NEAR)
[ "$M" -lt "$S" ] && S=$M
before=$(fragments)
ok=0
ip netns exec $CLI ping -M do -s $((S - 28)) -c 3 -i 0.3 -W 2 -q 10.8.0.1 >"$DIR/ping" 2>&1 || ok=1
grep -q ' 0% packet loss' "$DIR/ping" || ok=1
result $ok "a full-size packet crosses the tunnel"
after=$(fragments)
result "$([ "$after" = "$before" ]; echo $?)" "no fragments ($((after - before)) counted)"

echo "== idle for ${IDLE_SECS}s"
first=$(selected)
sleep "$IDLE_SECS"
dead=$(log | grep -c 'link is dead' || true)
result "$([ "$dead" = 0 ]; echo $?)" "the idle tunnel was not declared dead ($dead times)"
result "$([ "$(selected)" = "$first" ]; echo $?)" "the server did not change ($first -> $(selected))"
result "$(through; echo $?)" "traffic crosses after the idle time"

echo "== the server stops"
victim=$(selected)
other=a-far; [ "$victim" = a-far ] && other=z-near
kill "${SERVER[$victim]}"
start=$(date +%s)
while [ $(($(date +%s) - start)) -lt 200 ]; do
    [ "$(selected)" = "$other" ] && through && break
    sleep 2
done
result "$([ "$(selected)" = "$other" ] && through; echo $?)" \
    "the client moved to $other in $(($(date +%s) - start))s"

[ $RC = 0 ] || { echo "== client log"; log | tail -30; }
echo "RESULT rc=$RC"
exit $RC
