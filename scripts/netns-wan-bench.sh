#!/usr/bin/env bash
# Single-stream TCP throughput across a simulated long path: delay, rate limit and a small MTU.
# netns-bench.sh measures the CPU limit on a fast veth. This script measures what a real path shows:
# bursts, socket-buffer drops and the effect of the delay on TCP.
#
#   oxide-cli --veth (MTU $LINK_MTU, netem on both ends)-- oxide-srv
#
# Run with no root in a private user namespace (or with sudo):
#   unshare -Urnm bash -c 'mount -t tmpfs t /run && bash scripts/netns-wan-bench.sh'
# Env: BIN=target/release SECS=10 RUNS=3 MODES="direct kernel-wg oxide" TUN_MTU=1380 (empty: the
# default of the daemons) LINK_MTU=1460 DELAY=32ms RATE=400mbit LIMIT=6000 CPUS=0-3
#
# In a user namespace the daemons cannot go above net.core.rmem_max. Real root can.
set -euo pipefail

CLI=oxide-cli SRV=oxide-srv
BIN=${BIN:-target/release}
SECS=${SECS:-10} RUNS=${RUNS:-3} MODES=${MODES:-"direct kernel-wg oxide"}
TUN_MTU=${TUN_MTU-1380} LINK_MTU=${LINK_MTU:-1460}
DELAY=${DELAY:-32ms} RATE=${RATE:-400mbit} LIMIT=${LIMIT:-6000}
[ -n "${CPUS:-}" ] && taskset -cp "$CPUS" $$ >/dev/null
DIR=$(mktemp -d)
SRV_PID="" CLI_PID=""

stop() {
    for p in $SRV_PID $CLI_PID; do kill "$p" 2>/dev/null && wait "$p" 2>/dev/null || true; done
    SRV_PID="" CLI_PID=""
}
cleanup() {
    set +e
    stop
    ip netns del "$CLI" 2>/dev/null
    ip netns del "$SRV" 2>/dev/null
    rm -rf "$DIR"
}
trap cleanup EXIT

SERVERD=$(realpath "$BIN/oxide-serverd") CLIENT=$(realpath "$BIN/oxide-client")
SPRIV=$("$SERVERD" genkey); SPUB=$(echo "$SPRIV" | "$SERVERD" pubkey)
CPRIV=$("$CLIENT" genkey);  CPUB=$(echo "$CPRIV" | "$CLIENT" pubkey)

namespaces() {
    for ns in $CLI $SRV; do ip netns del "$ns" 2>/dev/null || true; done
    ip netns add $CLI; ip netns add $SRV
    ip link add veth-cs netns $CLI type veth peer name veth-sc netns $SRV
    ip -n $CLI addr add 10.50.0.2/24 dev veth-cs
    ip -n $SRV addr add 10.50.0.1/24 dev veth-sc
    for x in "$CLI veth-cs" "$SRV veth-sc"; do
        read -r ns dev <<<"$x"
        ip -n "$ns" link set lo up
        # gso_max_segs 1: netem must see wire-size packets, as a real link does.
        ip -n "$ns" link set "$dev" mtu "$LINK_MTU" gso_max_segs 1 up
        ip netns exec "$ns" tc qdisc add dev "$dev" root netem delay "$DELAY" rate "$RATE" limit "$LIMIT"
    done
}

start_oxide() {
    local mtu=""
    [ -n "$TUN_MTU" ] && mtu="mtu = $TUN_MTU"
    cat >"$DIR/server.toml" <<EOF
[interface]
private_key = "$SPRIV"
address = "10.8.0.1/24"
listen_port = 51820
$mtu
[[peer]]
public_key = "$CPUB"
allowed_ips = ["10.8.0.2/32"]
EOF
    cat >"$DIR/client.toml" <<EOF
[interface]
private_key = "$CPRIV"
address = "10.8.0.2/24"
$mtu
[[peer]]
public_key = "$SPUB"
endpoint = "10.50.0.1:51820"
allowed_ips = ["10.8.0.0/24"]
persistent_keepalive = 25
EOF
    chmod 600 "$DIR"/*.toml
    ip netns exec $SRV env RUST_LOG=warn "$SERVERD" up --config "$DIR/server.toml" >"$DIR/srv.log" 2>&1 &
    SRV_PID=$!
    ip netns exec $CLI env RUST_LOG=warn "$CLIENT" up --config "$DIR/client.toml" >"$DIR/cli.log" 2>&1 &
    CLI_PID=$!
    sleep 2
}

start_kernel_wg() {
    local mtu=${TUN_MTU:-1380} ns
    (umask 077; echo "$SPRIV" >"$DIR/s.key"; echo "$CPRIV" >"$DIR/c.key")
    for ns in $SRV $CLI; do ip -n $ns link add wg0 type wireguard; done
    ip netns exec $SRV wg set wg0 private-key /dev/stdin listen-port 51820 peer "$CPUB" \
        allowed-ips 10.8.0.2/32 <"$DIR/s.key"
    ip netns exec $CLI wg set wg0 private-key /dev/stdin peer "$SPUB" allowed-ips 10.8.0.0/24 \
        endpoint 10.50.0.1:51820 <"$DIR/c.key"
    ip -n $SRV addr add 10.8.0.1/24 dev wg0; ip -n $CLI addr add 10.8.0.2/24 dev wg0
    for ns in $SRV $CLI; do ip -n $ns link set wg0 mtu "$mtu" up; done
}

# Mbit/s of one TCP stream of $SECS seconds, as the receiver counts it. $1: up | down.
transfer() {
    local target=$2
    ip netns exec $SRV timeout $((SECS + 20)) python3 -c '
import socket, sys, time
secs, down = float(sys.argv[1]), sys.argv[2] == "down"
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 5201)); s.listen(1); s.settimeout(15); c, _ = s.accept(); c.settimeout(5)
buf = bytearray(1 << 16); n = 0; t0 = time.monotonic()
try:
    while time.monotonic() < t0 + secs:
        if down:
            c.sendall(buf)
        else:
            k = c.recv_into(buf)
            if not k: break
            n += k
except OSError:
    pass
if not down: print("%.1f" % (n * 8 / (time.monotonic() - t0) / 1e6))
' "$SECS" "$1" >"$DIR/srv.out" &
    local srv=$!
    sleep 0.3
    ip netns exec $CLI timeout $((SECS + 15)) python3 -c '
import socket, sys, time
secs, down = float(sys.argv[2]), sys.argv[3] == "down"
s = socket.create_connection((sys.argv[1], 5201), timeout=10); s.settimeout(5)
buf = bytearray(1 << 16); n = 0; t0 = time.monotonic()
try:
    while time.monotonic() < t0 + secs:
        if down:
            k = s.recv_into(buf)
            if not k: break
            n += k
        else:
            s.sendall(buf)
except OSError:
    pass
if down: print("%.1f" % (n * 8 / (time.monotonic() - t0) / 1e6))
' "$target" "$SECS" "$1" >"$DIR/cli.out" || true
    wait $srv || true
    if [ "$1" = up ]; then cat "$DIR/srv.out"; else cat "$DIR/cli.out"; fi
}

# UDP datagrams dropped because a socket buffer was full, in namespace $1.
rcvbuf_errors() {
    ip netns exec "$1" awk '/^Udp:/ { if (!h) { for (i=1;i<=NF;i++) col[$i]=i; h=1 } else print $col["RcvbufErrors"] }' /proc/net/snmp
}
tun_drops() { ip -n "$1" -s link show oxide0 2>/dev/null | awk '/TX:/ { getline; print $4 }'; }
cpu_seconds() { awk -v hz="$(getconf CLK_TCK)" '{ printf "%.1f", ($14 + $15) / hz }' "/proc/$1/stat"; }

for run in $(seq "$RUNS"); do
    for mode in $MODES; do
        for dir in up down; do
            namespaces
            target=10.8.0.1 extra=""
            case $mode in
                direct) target=10.50.0.1 ;;
                kernel-wg) start_kernel_wg ;;
                oxide) start_oxide ;;
            esac
            if ! ip netns exec $CLI ping -c 3 -i 0.2 -W 3 -q $target >/dev/null 2>&1; then
                echo "$mode $dir $run FAIL"; tail -5 "$DIR"/*.log; stop; continue
            fi
            mbps=$(transfer $dir $target)
            if [ $mode = oxide ]; then
                extra="rcvbuf_errors=$(rcvbuf_errors $CLI)/$(rcvbuf_errors $SRV) tun_drops=$(tun_drops $CLI)/$(tun_drops $SRV)"
                extra="$extra cpu_s=$(cpu_seconds "$CLI_PID")/$(cpu_seconds "$SRV_PID")"
            fi
            echo "$mode $dir $run $mbps $extra" | tee -a "$DIR/results"
            stop
        done
    done
done

python3 - "$DIR/results" <<'PY'
import statistics, sys
rows = {}
for line in open(sys.argv[1]):
    mode, direction, _, mbps = line.split()[:4]
    rows.setdefault((mode, direction), []).append(float(mbps))
print(f"\n{'MODE':<10} {'DIR':<5} {'Mbit/s median':>14} {'range':>17}")
for (mode, direction), v in rows.items():
    span = f"{min(v):.0f} to {max(v):.0f}"
    print(f"{mode:<10} {direction:<5} {statistics.median(v):>14.0f} {span:>17}")
PY
echo "delay $DELAY each way, rate $RATE, link MTU $LINK_MTU, tunnel MTU ${TUN_MTU:-default}, ${SECS}s runs," \
     "load $(cut -d' ' -f1 /proc/loadavg)"
