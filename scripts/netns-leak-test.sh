#!/usr/bin/env bash
# Leak and failover verification: capture on the client's underlay, and fail on any packet that
# is not permitted, IPv4 or IPv6.
#
#   1. Kill switch + failover. The client uses server A. A dies (kill -9). The client must reach
#      the "internet" again through server B with the same device key. From the start of the kill
#      switch to the end, only WireGuard to A or B and HTTP to the control plane may leave.
#   2. Deliberate disconnect. SIGTERM removes the kill switch and restores the routes.
#   3. No kill switch. The tunnel carries only IPv4, and the host has working IPv6. No IPv6
#      packet to the "internet" may leave.
#   4. mimic (TCP) + kill switch. The client connects. When the server dies, the client process
#      stays alive, the kill switch stays active, and nothing leaks.
#   5. Crash. After kill -9 the kill switch stays. `unblock` removes it, and restores the routes
#      and the DNS configuration.
#
# In all parts the host also sends DNS queries to the server in resolv.conf. The operator's DNS
# address is the same as the address of the resolver on the client's local network, which is the
# worst case: only a host route keeps the queries in the tunnel. The client has a private
# /etc, so the test does not change the files of the host.
#
# Before the client starts, a control capture must SEE the test traffic on both families. If it
# does not, the test cannot detect a leak and it fails.
#
# Topology: a router namespace joins all others. It also hosts the control plane (10.73.0.1).
#
#   oxide-cli --10.70.0.0/24, fd00:70::/64-- oxide-rtr --10.71.0.0/24-- oxide-srva (wg)
#                                               |  \-----10.72.0.0/24-- oxide-srvb (wg)
#                                               |   \----10.74.0.0/24-- oxide-srvm (mimic)
#                                               \--10.60.0.0/24, fd00:60::/64-- oxide-net
#
# WireGuard finds a dead peer after 150 s, so the test takes approximately 5 minutes.
# Requires root, tcpdump, nft, curl and python3.  Run:  sudo bash scripts/netns-leak-test.sh
set -euo pipefail

CLI=oxide-cli RTR=oxide-rtr NET=oxide-net
ALL_NS="$CLI $RTR $NET oxide-srva oxide-srvb oxide-srvm"
DIR=$(mktemp -d)
BIN=target/debug
CP_IP=10.73.0.1
CPURL="http://$CP_IP:8080"
NET4=10.60.0.2 NET6=fd00:60::2
LAN_DNS=10.70.0.1
declare -A SRV_IP=([a]=10.71.0.2 [b]=10.72.0.2 [m]=10.74.0.2)
declare -A SRV_PID=()
CLI_PID="" CAP_PID="" GEN_PID="" CP_PID="" ECHO_PID=""
RC=0

pass() { echo "  $1: PASS ✓"; }
fail() { echo "  $1: FAIL ✗"; RC=1; }

cleanup() {
    set +e
    for pid in "$CLI_PID" "$CAP_PID" "$GEN_PID" "$CP_PID" "$ECHO_PID" "${SRV_PID[@]}"; do
        [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
    done
    for ns in $ALL_NS; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    rm -rf "$DIR"
}
trap cleanup EXIT

if [ -z "${OXIDE_SKIP_BUILD:-}" ]; then
    echo "== building =="
    ( . "$HOME/.cargo/env" 2>/dev/null; cargo build -p oxide-serverd -p oxide-client -p oxide-control-plane )
fi
SERVERD="$PWD/$BIN/oxide-serverd"
CLIENT="$PWD/$BIN/oxide-client"
CP_BIN="$PWD/$BIN/oxide-control-plane"
DB="$DIR/cp.db"

# Wait until file $1 has a line that matches $2, for $3 seconds. Colour codes are removed.
wait_log() {
    for _ in $(seq 1 "$3"); do
        sed -E 's/\x1b\[[0-9;]*m//g' "$1" 2>/dev/null | grep -E "$2" >/dev/null && return 0
        sleep 1
    done
    return 1
}

# The source address that the internet host sees, or nothing.
exit_ip() { ip netns exec "$CLI" curl -s --max-time 3 "http://$NET4:9000" || true; }

# Wait until the internet host sees source address $1, for $2 tries.
wait_exit_ip() {
    for _ in $(seq 1 "$2"); do
        [ "$(exit_ip)" = "$1" ] && return 0
        sleep 1
    done
    return 1
}

echo "== namespaces + veths (dual stack) =="
for ns in $ALL_NS; do ip netns del "$ns" 2>/dev/null || true; done
for ns in $ALL_NS; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
# link <namespace> <router interface> <IPv4 /24 prefix>
link() {
    ip link add eth0 netns "$1" type veth peer name "$2" netns "$RTR"
    ip -n "$1" addr add "$3.2/24" dev eth0
    ip -n "$RTR" addr add "$3.1/24" dev "$2"
    ip -n "$1" link set eth0 up
    ip -n "$RTR" link set "$2" up
    ip -n "$1" route add default via "$3.1"
}
link "$CLI" to-cli 10.70.0
link oxide-srva to-srva 10.71.0
link oxide-srvb to-srvb 10.72.0
link oxide-srvm to-srvm 10.74.0
link "$NET" to-net 10.60.0
ip -n "$RTR" addr add "$CP_IP/32" dev lo
ip netns exec "$RTR" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for spec in "$CLI to-cli fd00:70" "$NET to-net fd00:60"; do
    read -r ns rif prefix <<<"$spec"
    ip -n "$ns" addr add "$prefix::2/64" dev eth0 nodad
    ip -n "$RTR" addr add "$prefix::1/64" dev "$rif" nodad
    ip -n "$ns" -6 route add default via "$prefix::1"
done
sleep 2

echo "== 'internet' host that echoes the caller's address =="
ip netns exec "$NET" python3 -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(self.client_address[0].encode())
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 9000), H).serve_forever()
' >"$DIR/echo.log" 2>&1 &
ECHO_PID=$!

echo "== control plane + servers a, b (WireGuard) and m (mimic) =="
OBFS=$("$SERVERD" genkey)
for id in a b m; do
    PRIV=$("$SERVERD" genkey); PUB=$(echo "$PRIV" | "$SERVERD" pubkey)
    port=51820; extra=(); stealth=""
    if [ "$id" = m ]; then
        # Not a candidate for automatic selection in part 1: it has its own country.
        port=443; extra=(--transport mimic --obfuscation-key "$OBFS" --country XM)
        stealth=$'transport = "mimic"\nobfuscation_key = "'"$OBFS"'"'
    else
        extra=(--country XA)
    fi
    extra+=(--dns "$LAN_DNS")
    third=$(( $(printf '%d' "'$id") - 96 + 80 ))
    "$CP_BIN" --db "$DB" add-server --id "$id" --public-key "$PUB" \
        --endpoint "${SRV_IP[$id]}:$port" --cidr "10.$third.0.0/24" "${extra[@]}" >"$DIR/add.log"
    TOKEN=$(awk '/auth_token:/{print $NF}' "$DIR/add.log")
    cat >"$DIR/$id.toml" <<TOML
[interface]
private_key = "$PRIV"
address = "10.$third.0.1/24"
listen_port = $port
$stealth
[nat]
egress = "eth0"
allow = ["10.60.0.0/24", "10.70.0.0/24"] # the networks of this test have private addresses
[control_plane]
url = "$CPURL"
server_id = "$id"
token = "$TOKEN"
poll_interval_secs = 5
TOML
done
ip netns exec "$RTR" env RUST_LOG=warn "$CP_BIN" --db "$DB" serve --listen "$CP_IP:8080" \
    >"$DIR/cp.log" 2>&1 &
CP_PID=$!
sleep 1
for id in a b m; do
    ip netns exec "oxide-srv$id" env RUST_LOG=info "$SERVERD" up --config "$DIR/$id.toml" \
        >"$DIR/srv$id.log" 2>&1 &
    SRV_PID[$id]=$!
done
sleep 2
ACCT=$(ip netns exec "$CLI" "$CLIENT" account --control-plane "$CPURL" | tr -dc '0-9')

# Test traffic: UDP to the internet host on both families and, with "onlink", also to the
# gateway, which is reachable with no default route.
mkdir "$DIR/etc"
cp /etc/hosts /etc/nsswitch.conf /etc/passwd /etc/ld.so.cache "$DIR/etc/" 2>/dev/null || true
RESOLV="$DIR/etc/resolv.conf"
printf 'nameserver %s\n' "$LAN_DNS" | tee "$RESOLV" >"$DIR/resolv.orig"
start_traffic() {
    ip netns exec "$CLI" bash -c '
        while :; do
            for dst in "${@:2}"; do echo leak >"/dev/udp/$dst/9"; done 2>/dev/null
            while read -r key dns; do
                [ "$key" = nameserver ] && echo query >"/dev/udp/$dns/53"
            done <"$1" 2>/dev/null
            sleep 0.2
        done' _ "$RESOLV" "$NET4" "$NET6" ${1:+10.70.0.1 fd00:70::1} &
    GEN_PID=$!
}
stop_traffic() { kill "$GEN_PID" 2>/dev/null || true; wait "$GEN_PID" 2>/dev/null || true; GEN_PID=""; }

# Capture the packets that the client sends on the underlay (router side, inbound).
start_capture() {
    ip netns exec "$RTR" tcpdump -i to-cli -n -Q in -U -w "$1" 2>"$DIR/tcpdump.log" &
    CAP_PID=$!
    wait_log "$DIR/tcpdump.log" "listening on" 10
}
stop_capture() { sleep 1; kill -TERM "$CAP_PID"; wait "$CAP_PID" 2>/dev/null || true; CAP_PID=""; }
count() { tcpdump -n -r "$1" "$2" 2>/dev/null | wc -l; }

WG_A="(src host 10.70.0.2 and udp and dst host ${SRV_IP[a]} and dst port 51820)"
WG_B="(src host 10.70.0.2 and udp and dst host ${SRV_IP[b]} and dst port 51820)"
MIMIC="(src host 10.70.0.2 and tcp and dst host ${SRV_IP[m]} and dst port 443)"
API="(src host 10.70.0.2 and tcp and dst host $CP_IP and dst port 8080)"

# assert_only <pcap> <permitted filter> <name>
assert_only() {
    local bad
    bad=$(count "$1" "not (arp or $2)")
    if [ "$bad" = 0 ]; then
        pass "$3 (0 other packets)"
    else
        fail "$3 ($bad packets that are not permitted)"
        tcpdump -n -r "$1" "not (arp or $2)" 2>/dev/null | head -20 | sed 's/^/    /'
    fi
}

# Run the client with a private /etc. Also hide systemd-resolved: `resolvectl` in a namespace
# finds the index of oxide0 there, and the host's daemon uses it for a link of the host.
as_client() {
    exec ip netns exec "$CLI" unshare -m bash -c '
        [ ! -d /run/systemd/resolve ] || mount -t tmpfs none /run/systemd/resolve
        mount --bind "$1" /etc && shift && exec "$@"' _ "$DIR/etc" "$@"
}
start_client() { # start_client <log> <args...>
    local log=$1; shift
    as_client env RUST_LOG=info "$CLIENT" connect --control-plane "$CPURL" \
        --account "$ACCT" --key-file "$DIR/device.key" "$@" >"$log" 2>&1 &
    CLI_PID=$!
}
stop_client() { kill -TERM "$CLI_PID" 2>/dev/null || true; wait "$CLI_PID" 2>/dev/null || true; CLI_PID=""; }

# assert_dns <tunnel|original> <name>
assert_dns() {
    local state="neither the original nor ours"
    if cmp -s "$RESOLV" "$DIR/resolv.orig"; then
        state=original
    elif grep -q "Managed by oxide-vpn" "$RESOLV"; then
        state=tunnel
    fi
    if [ "$state" = "$1" ]; then pass "$2"; else fail "$2 (state: $state)"; fi
}

# assert_ks <active|absent> <name>. Reads the full rule set, and prints it if the check fails.
# Do not use "nft | grep -q" here: grep stops at the first match, nft then gets SIGPIPE, and
# pipefail makes a true result false. An nft error is "unreadable", so it cannot pass as "absent".
assert_ks() {
    local rules state
    if ! rules=$(ip netns exec "$CLI" nft list ruleset 2>&1); then
        state=unreadable
    elif [[ $rules != *"table inet oxide-ks "* ]]; then
        state=absent
    elif [[ $rules == *"hook output"*"policy drop;"* ]]; then
        state=active
    else
        state="present, but without a drop policy"
    fi
    if [ "$state" = "$1" ]; then
        pass "$2"
    else
        fail "$2 (state: $state)"
        echo "$rules" | sed 's/^/    /'
    fi
}

echo
assert_ks absent "no kill switch at the start"
echo "== 0. control: without a VPN the capture sees the test traffic =="
start_capture "$DIR/0.pcap"; start_traffic onlink; sleep 3; stop_traffic; stop_capture
if [ "$(count "$DIR/0.pcap" "udp dst port 9 and dst host $NET4")" -gt 0 ] &&
   [ "$(count "$DIR/0.pcap" "ip6 and udp dst port 9 and dst host $NET6")" -gt 0 ] &&
   [ "$(count "$DIR/0.pcap" "udp dst port 9 and dst host 10.70.0.1")" -gt 0 ] &&
   [ "$(count "$DIR/0.pcap" "udp dst port 53 and dst host $LAN_DNS")" -gt 0 ]; then
    pass "IPv4, IPv6, on-link and DNS leaks are detectable"
else
    fail "IPv4, IPv6, on-link and DNS leaks are detectable"
fi

echo
echo "== 1. kill switch + failover from one server to the other =="
start_client "$DIR/cli1.log" --country XA --kill-switch
if ! wait_log "$DIR/cli1.log" "kill switch enabled; it stays active" 15; then
    fail "the kill switch started"; cat "$DIR/cli1.log"; exit 1
fi
assert_ks active "the kill switch is active"
start_capture "$DIR/1.pcap"; start_traffic onlink
# Wait for the first tunnel, then find the server that it uses.
FIRST=""
for _ in $(seq 1 40); do
    case "$(exit_ip)" in
        "${SRV_IP[a]}") FIRST=a; SECOND=b; break ;;
        "${SRV_IP[b]}") FIRST=b; SECOND=a; break ;;
    esac
    sleep 1
done
if [ -z "$FIRST" ]; then
    fail "the first tunnel carries traffic"; cat "$DIR/cli1.log"; exit 1
fi
pass "the first tunnel carries traffic (server $FIRST)"
assert_dns tunnel "the client changes the DNS configuration"
kill -9 "${SRV_PID[$FIRST]}"; unset "SRV_PID[$FIRST]"
echo "  killed server $FIRST; waiting for the failover (up to 300 s) ..."
if wait_exit_ip "${SRV_IP[$SECOND]}" 75; then
    pass "traffic continues through server $SECOND with the same key"
else
    fail "traffic continues through server $SECOND with the same key"
fi
assert_ks active "the kill switch is still active"
stop_traffic; stop_capture
assert_only "$DIR/1.pcap" "$WG_A or $WG_B or $API" "no leak from start to failover"
if [ "$(count "$DIR/1.pcap" "$WG_A")" -gt 0 ] && [ "$(count "$DIR/1.pcap" "$WG_B")" -gt 0 ]; then
    pass "the capture has WireGuard packets to both servers"
else
    fail "the capture has WireGuard packets to both servers"
fi

echo
echo "== 2. a deliberate disconnect restores the host =="
assert_ks active "the kill switch is active before the disconnect"
stop_client
assert_ks absent "the kill switch is removed"
assert_dns original "the DNS configuration is restored"
if wait_exit_ip 10.70.0.2 5; then pass "direct IPv4 works again"; else fail "direct IPv4 works again"; fi
if ip netns exec "$CLI" ping -6 -c 1 -W 2 "$NET6" >/dev/null 2>&1; then
    pass "direct IPv6 works again"
else
    fail "direct IPv6 works again"
fi

echo
echo "== 3. no kill switch: IPv6 and DNS do not go around the IPv4 tunnel =="
start_client "$DIR/cli3.log" --server "$SECOND"
if wait_exit_ip "${SRV_IP[$SECOND]}" 30; then pass "tunnel up"; else fail "tunnel up"; fi
start_capture "$DIR/3.pcap"; start_traffic; sleep 5; stop_traffic; stop_capture
# Neighbour discovery and multicast on the local link are not a leak. All else must be the tunnel.
ND="(icmp6 and (ip6[40] = 135 or ip6[40] = 136)) or (ip6 and dst net ff02::/16)"
assert_only "$DIR/3.pcap" "$WG_A or $WG_B or $API or $ND" "no IPv4, IPv6 or DNS leak"
stop_client

echo
echo "== 4. mimic (TCP) with the kill switch, then a dead server =="
start_client "$DIR/cli4.log" --server m --kill-switch
if ! wait_log "$DIR/cli4.log" "kill switch enabled; it stays active" 15; then
    fail "the kill switch started"; cat "$DIR/cli4.log"; exit 1
fi
start_capture "$DIR/4.pcap"; start_traffic onlink
if wait_exit_ip "${SRV_IP[m]}" 30; then
    pass "mimic connects with the kill switch"
else
    fail "mimic connects with the kill switch"
fi
kill -9 "${SRV_PID[m]}"; unset "SRV_PID[m]"
if wait_log "$DIR/cli4.log" "link dropped; reconnecting" 30; then
    pass "a closed stream leads to a reconnect"
else
    fail "a closed stream leads to a reconnect"
fi
sleep 5
if kill -0 "$CLI_PID" 2>/dev/null; then pass "the client is still alive"; else fail "the client is still alive"; fi
assert_ks active "the kill switch is still active"
stop_traffic; stop_capture
assert_only "$DIR/4.pcap" "$MIMIC or $API" "no leak before and after the server died"
stop_client
assert_ks absent "the kill switch is removed"

echo
echo "== 5. a crash keeps the kill switch, and unblock restores the host =="
ROUTES_BEFORE=$(ip -n "$CLI" route)
start_client "$DIR/cli5.log" --server "$SECOND" --kill-switch
if wait_exit_ip "${SRV_IP[$SECOND]}" 30; then pass "tunnel up"; else fail "tunnel up"; fi
kill -9 "$CLI_PID"; wait "$CLI_PID" 2>/dev/null || true; CLI_PID=""
sleep 1
assert_ks active "the kill switch is still active"
if [ -z "$(exit_ip)" ]; then pass "no traffic after the crash"; else fail "no traffic after the crash"; fi
if (as_client "$CLIENT" unblock); then pass "unblock succeeds"; else fail "unblock succeeds"; fi
assert_ks absent "the kill switch is removed"
assert_dns original "the DNS configuration is restored"
if [ "$(ip -n "$CLI" route)" = "$ROUTES_BEFORE" ]; then
    pass "the routes are restored"
else
    fail "the routes are restored"; ip -n "$CLI" route | sed 's/^/    /'
fi
if wait_exit_ip 10.70.0.2 5; then pass "direct IPv4 works again"; else fail "direct IPv4 works again"; fi

if [ $RC -ne 0 ]; then
    for log in cp srva srvb srvm cli1 cli3 cli4 cli5; do
        echo "== $log log (end) =="; tail -40 "$DIR/$log.log" 2>/dev/null || true
    done
fi
echo
if [ $RC -eq 0 ]; then
    echo "RESULT: PASS ✓  failover works, and only permitted packets left the client."
else
    echo "RESULT: FAIL ✗  (see above)"
fi
exit $RC
