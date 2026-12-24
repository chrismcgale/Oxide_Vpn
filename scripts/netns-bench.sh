#!/usr/bin/env bash
# Throughput + latency benchmark across the tunnel, per transport.
#
# Topology — two namespaces joined by one veth (same as netns-test.sh):
#
#   oxide-cli --10.50.0.0/24-- oxide-srv
#   tunnel 10.8.0.2             tunnel 10.8.0.1
#
# For each mode, a TCP bulk transfer runs client -> server THROUGH the tunnel for $SECS
# seconds, plus a 20-ping RTT sample. "veth" is the raw underlay (no VPN) as a ceiling.
#
# Modes: veth · plain · obfs · quic · daita (obfs + constant-rate cells) · kernel-wg (if the
# wireguard module + wg are available; a reference point, not Oxide).
#
# Uses iperf3 when installed, else a small Python TCP sender/receiver (single stream).
# Builds RELEASE binaries (debug numbers are meaningless for a benchmark).
#
# Requires root.  Run:  sudo bash scripts/netns-bench.sh   (env: SECS=5 MODES="plain obfs")
set -euo pipefail

CLI=oxide-cli
SRV=oxide-srv
DIR=$(mktemp -d)
BIN=target/release
SECS=${SECS:-5}
MODES=${MODES:-"veth plain obfs quic daita kernel-wg"}

cleanup() {
    set +e
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
    [ -n "${CLI_PID:-}" ] && kill "$CLI_PID" 2>/dev/null
    [ -n "${SINK_PID:-}" ] && kill "$SINK_PID" 2>/dev/null
    ip netns del "$CLI" 2>/dev/null
    ip netns del "$SRV" 2>/dev/null
    rm -rf "$DIR"
}
trap cleanup EXIT

if [ -z "${OXIDE_SKIP_BUILD:-}" ]; then
    echo "== building (release) =="
    ( . "$HOME/.cargo/env" 2>/dev/null; cargo build --release -p oxide-serverd -p oxide-client )
fi
SERVERD="$PWD/$BIN/oxide-serverd"
CLIENT="$PWD/$BIN/oxide-client"

SPRIV=$("$SERVERD" genkey); SPUB=$(echo "$SPRIV" | "$SERVERD" pubkey)
CPRIV=$("$CLIENT"  genkey); CPUB=$(echo "$CPRIV" | "$CLIENT"  pubkey)
OBFS=$("$SERVERD" genkey) # any 32-byte base64 value works as the shared obfuscation key

fresh_namespaces() {
    for ns in "$CLI" "$SRV"; do ip netns del "$ns" 2>/dev/null || true; done
    ip netns add "$CLI"; ip netns add "$SRV"
    ip link add veth-cs netns "$CLI" type veth peer name veth-sc netns "$SRV"
    ip -n "$CLI" addr add 10.50.0.2/24 dev veth-cs
    ip -n "$SRV" addr add 10.50.0.1/24 dev veth-sc
    for ns in "$CLI" "$SRV"; do ip -n "$ns" link set lo up; done
    ip -n "$CLI" link set veth-cs up
    ip -n "$SRV" link set veth-sc up
}

# Extra [interface] lines for a mode (same on both ends).
iface_extra() {
    case $1 in
        plain) ;;
        obfs)  printf 'obfuscation_key = "%s"\ntransport = "obfs"\n' "$OBFS" ;;
        quic)  printf 'obfuscation_key = "%s"\ntransport = "quic"\n' "$OBFS" ;;
        daita) printf 'obfuscation_key = "%s"\ntransport = "obfs"\ndaita = true\n' "$OBFS" ;;
    esac
}

start_oxide() { # <mode>
    cat > "$DIR/server.toml" <<EOF
[interface]
private_key = "$SPRIV"
address = "10.8.0.1/24"
listen_port = 51820
$(iface_extra "$1")
[[peer]]
public_key = "$CPUB"
allowed_ips = ["10.8.0.2/32"]
EOF
    cat > "$DIR/client.toml" <<EOF
[interface]
private_key = "$CPRIV"
address = "10.8.0.2/24"
$(iface_extra "$1")
[[peer]]
public_key = "$SPUB"
endpoint = "10.50.0.1:51820"
allowed_ips = ["10.8.0.0/24"]
persistent_keepalive = 25
EOF
    ip netns exec "$SRV" env RUST_LOG=warn "$SERVERD" up --config "$DIR/server.toml" >"$DIR/srv.log" 2>&1 &
    SRV_PID=$!
    ip netns exec "$CLI" env RUST_LOG=warn "$CLIENT" up --config "$DIR/client.toml" >"$DIR/cli.log" 2>&1 &
    CLI_PID=$!
    sleep 3
}

# Give a private key to `wg set`. Ubuntu's AppArmor profile for `wg` blocks reads from /tmp
# ("fopen: Permission denied" in CI), so pass the key on stdin first, and if that is also
# blocked, use a temporary file under /etc/wireguard (which the profile permits).
wg_set_key() { # <ns> <ifname> <privkey-file>
    local ns=$1 ifn=$2 key=$3
    if ip netns exec "$ns" wg set "$ifn" private-key /dev/stdin < "$key" 2>/dev/null; then
        return 0
    fi
    local etc
    mkdir -p /etc/wireguard
    etc=$(mktemp -d /etc/wireguard/oxide-test.XXXXXX)
    install -m 600 "$key" "$etc/k"
    ip netns exec "$ns" wg set "$ifn" private-key "$etc/k"
    rm -rf "$etc"
}

start_kernel_wg() {
    umask 077
    echo "$SPRIV" > "$DIR/s.key"; echo "$CPRIV" > "$DIR/c.key"
    ip -n "$SRV" link add wg0 type wireguard 2>/dev/null || return 1
    ip -n "$CLI" link add wg0 type wireguard
    wg_set_key "$SRV" wg0 "$DIR/s.key"
    wg_set_key "$CLI" wg0 "$DIR/c.key"
    ip netns exec "$SRV" wg set wg0 listen-port 51820 peer "$CPUB" allowed-ips 10.8.0.2/32
    ip netns exec "$CLI" wg set wg0 peer "$SPUB" allowed-ips 10.8.0.0/24 endpoint 10.50.0.1:51820
    ip -n "$SRV" addr add 10.8.0.1/24 dev wg0; ip -n "$SRV" link set wg0 mtu 1420 up
    ip -n "$CLI" addr add 10.8.0.2/24 dev wg0; ip -n "$CLI" link set wg0 mtu 1420 up
}

stop_all() {
    for p in "${SRV_PID:-}" "${CLI_PID:-}" "${SINK_PID:-}"; do
        [ -n "$p" ] && { kill "$p" 2>/dev/null; wait "$p" 2>/dev/null || true; }
    done
    SRV_PID=""; CLI_PID=""; SINK_PID=""
}

# Prints Mbit/s for a $SECS-second single-stream TCP transfer CLI -> $1.
throughput() {
    local target=$1
    if command -v iperf3 >/dev/null; then
        ip netns exec "$SRV" iperf3 -s -1 -D -p 5201 >/dev/null 2>&1; sleep 0.5
        ip netns exec "$CLI" iperf3 -c "$target" -p 5201 -t "$SECS" -J 2>/dev/null |
            python3 -c 'import json,sys; print("%.0f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6))'
    else
        # The RECEIVER measures goodput (bytes that actually arrived in the window), so a
        # slow or shaped mode (DAITA) reports its real rate instead of the sender's buffer.
        # Every socket has a timeout, so no mode can block the benchmark forever.
        ip netns exec "$SRV" python3 -c '
import socket, sys, time
secs=float(sys.argv[1])
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 5201)); s.listen(1); s.settimeout(10); c,_=s.accept()
c.settimeout(0.5); b=bytearray(1<<20); n=0; t0=time.monotonic(); end=t0+secs
while time.monotonic()<end:
    try:
        k=c.recv_into(b)
    except socket.timeout:
        continue
    if not k: break
    n+=k
print("%.1f" % (n*8/(time.monotonic()-t0)/1e6))' "$SECS" >"$DIR/sink.out" 2>/dev/null &
        SINK_PID=$!; sleep 0.5
        ip netns exec "$CLI" timeout $((SECS + 5)) python3 -c '
import socket, sys, time
secs=float(sys.argv[2]); s=socket.create_connection((sys.argv[1], 5201), timeout=5)
s.settimeout(0.5); buf=b"\0"*(1<<16); end=time.monotonic()+secs+0.5
while time.monotonic()<end:
    try: s.send(buf)
    except socket.timeout: pass
    except OSError: break
s.close()' "$target" "$SECS" 2>/dev/null || true
        wait "$SINK_PID" 2>/dev/null || true; SINK_PID=""
        cat "$DIR/sink.out"
    fi
}

rtt() { # avg RTT in ms over 20 pings
    ip netns exec "$CLI" ping -c 20 -i 0.05 -q "$1" 2>/dev/null |
        awk -F/ '/^rtt|^round-trip/ {printf "%.3f", $5}'
}

echo
printf '%-10s %12s %10s\n' MODE "Mbit/s" "RTT ms"
printf '%-10s %12s %10s\n' ---- ------ ------
for mode in $MODES; do
    fresh_namespaces
    target=10.8.0.1
    case $mode in
        veth) target=10.50.0.1 ;;
        kernel-wg)
            if ! command -v wg >/dev/null || ! start_kernel_wg; then
                printf '%-10s %12s %10s\n' "$mode" "n/a" "n/a"; continue
            fi
            sleep 1 ;;
        *) start_oxide "$mode" ;;
    esac
    if ! ip netns exec "$CLI" ping -c 2 -W 2 "$target" >/dev/null 2>&1; then
        printf '%-10s %12s %10s\n' "$mode" "FAIL" "-"
        cat "$DIR/srv.log" "$DIR/cli.log" 2>/dev/null | tail -10
        stop_all; continue
    fi
    lat=$(rtt "$target")
    mbps=$(throughput "$target")
    printf '%-10s %12s %10s\n' "$mode" "$mbps" "$lat"
    stop_all
done
echo
echo "tool: $(command -v iperf3 >/dev/null && echo iperf3 || echo 'python single-stream TCP')," \
     "${SECS}s per mode, $(nproc) CPUs, kernel $(uname -r)"
