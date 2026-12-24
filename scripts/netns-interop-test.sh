#!/usr/bin/env bash
# Interop live verification: Oxide talks to the Linux KERNEL WireGuard implementation.
#
# Proves the README claim "interoperates with stock wg tooling", in both directions:
#
#   A) kernel WireGuard server  <-- handshake + ping --  oxide-client
#   B) oxide-serverd            <-- handshake + ping --  kernel WireGuard client
#
# Topology — two namespaces joined by one veth:
#
#   oxide-cli --10.50.0.0/24-- oxide-srv
#      .2                       .1  (UDP :51820)
#   tunnel 10.8.0.2             tunnel 10.8.0.1
#
# The kernel side uses `ip link add type wireguard` + `wg set` (wireguard-tools). Keys come
# from `oxide-serverd genkey` / `pubkey`, which also proves key-format compatibility.
#
# Requires root, the `wireguard` kernel module (auto-loaded on first use), and `wg`.
# Run:  sudo bash scripts/netns-interop-test.sh
set -euo pipefail

CLI=oxide-cli
SRV=oxide-srv
DIR=$(mktemp -d)
BIN=target/debug

cleanup() {
    set +e
    [ -n "${OX_PID:-}" ] && kill "$OX_PID" 2>/dev/null
    ip netns del "$CLI" 2>/dev/null
    ip netns del "$SRV" 2>/dev/null
    rm -rf "$DIR"
}
trap cleanup EXIT

command -v wg >/dev/null || { echo "SKIP: wg (wireguard-tools) not installed"; exit 2; }

if [ -z "${OXIDE_SKIP_BUILD:-}" ]; then
    echo "== building =="
    ( . "$HOME/.cargo/env" 2>/dev/null; cargo build -p oxide-serverd -p oxide-client )
fi
SERVERD="$PWD/$BIN/oxide-serverd"
CLIENT="$PWD/$BIN/oxide-client"

echo "== keys (oxide genkey; the kernel side reads the same base64 format) =="
SPRIV=$("$SERVERD" genkey); SPUB=$(echo "$SPRIV" | "$SERVERD" pubkey)
CPRIV=$("$CLIENT"  genkey); CPUB=$(echo "$CPRIV" | "$CLIENT"  pubkey)
umask 077
echo "$SPRIV" > "$DIR/s.key"
echo "$CPRIV" > "$DIR/c.key"
# Cross-check: stock `wg pubkey` must derive the same public keys as Oxide.
RC=0
if [ "$(wg pubkey < "$DIR/s.key")" = "$SPUB" ] && [ "$(wg pubkey < "$DIR/c.key")" = "$CPUB" ]; then
    echo "  key derivation matches stock wg pubkey: PASS ✓"
else
    echo "  key derivation matches stock wg pubkey: FAIL ✗"; RC=1
fi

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

# kernel_wg <ns> <ifname> <privkey-file> <addr> <listen-port|""> <peer-pub> <peer-allowed> <peer-endpoint|"">
kernel_wg() {
    local ns=$1 ifn=$2 key=$3 addr=$4 port=$5 ppub=$6 pallowed=$7 pend=$8
    ip -n "$ns" link add "$ifn" type wireguard
    wg_set_key "$ns" "$ifn" "$key"
    local args=()
    [ -n "$port" ] && args+=(listen-port "$port")
    args+=(peer "$ppub" allowed-ips "$pallowed" persistent-keepalive 25)
    [ -n "$pend" ] && args+=(endpoint "$pend")
    ip netns exec "$ns" wg set "$ifn" "${args[@]}"
    ip -n "$ns" addr add "$addr" dev "$ifn"
    ip -n "$ns" link set "$ifn" up
}

ping_check() { # <label> <ns> <target>
    local ok=""
    for _ in 1 2 3 4 5; do
        if ip netns exec "$2" ping -c 1 -W 2 "$3" >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
    done
    if [ -n "$ok" ]; then echo "  $1: PASS ✓"; else echo "  $1: FAIL ✗"; RC=1; fi
}

handshake_check() { # <label> <ns> <ifname>
    local hs
    hs=$(ip netns exec "$2" wg show "$3" latest-handshakes | awk '{print $2}')
    if [ -n "$hs" ] && [ "$hs" != "0" ]; then
        echo "  $1: PASS ✓  (kernel reports a completed handshake)"
    else
        echo "  $1: FAIL ✗"; RC=1
    fi
}

dump_logs() {
    echo "== oxide log =="; cat "$DIR/ox.log" 2>/dev/null || true
    for ns in "$CLI" "$SRV"; do ip netns exec "$ns" wg show 2>/dev/null || true; done
}

# ---------------------------------------------------------------------------------------
echo "== A) kernel WireGuard server  <->  oxide-client =="
fresh_namespaces
kernel_wg "$SRV" wg0 "$DIR/s.key" 10.8.0.1/24 51820 "$CPUB" 10.8.0.2/32 ""
cat > "$DIR/client.toml" <<EOF
[interface]
private_key = "$CPRIV"
address = "10.8.0.2/24"
[[peer]]
public_key = "$SPUB"
endpoint = "10.50.0.1:51820"
allowed_ips = ["10.8.0.0/24"]
persistent_keepalive = 25
EOF
ip netns exec "$CLI" env RUST_LOG=info "$CLIENT" up --config "$DIR/client.toml" >"$DIR/ox.log" 2>&1 &
OX_PID=$!
sleep 3
RC_BEFORE=$RC
ping_check "oxide-client -> kernel server (10.8.0.1)" "$CLI" 10.8.0.1
ping_check "kernel server -> oxide-client (10.8.0.2)" "$SRV" 10.8.0.2
handshake_check "kernel server handshake" "$SRV" wg0
[ $RC -ne "$RC_BEFORE" ] && dump_logs
kill "$OX_PID" 2>/dev/null; wait "$OX_PID" 2>/dev/null || true; OX_PID=""

# ---------------------------------------------------------------------------------------
echo "== B) oxide-serverd  <->  kernel WireGuard client =="
fresh_namespaces
cat > "$DIR/server.toml" <<EOF
[interface]
private_key = "$SPRIV"
address = "10.8.0.1/24"
listen_port = 51820
[[peer]]
public_key = "$CPUB"
allowed_ips = ["10.8.0.2/32"]
EOF
ip netns exec "$SRV" env RUST_LOG=info "$SERVERD" up --config "$DIR/server.toml" >"$DIR/ox.log" 2>&1 &
OX_PID=$!
sleep 2
kernel_wg "$CLI" wg0 "$DIR/c.key" 10.8.0.2/24 "" "$SPUB" 10.8.0.0/24 10.50.0.1:51820
RC_BEFORE=$RC
ping_check "kernel client -> oxide-serverd (10.8.0.1)" "$CLI" 10.8.0.1
ping_check "oxide-serverd -> kernel client (10.8.0.2)" "$SRV" 10.8.0.2
handshake_check "kernel client handshake" "$CLI" wg0
[ $RC -ne "$RC_BEFORE" ] && dump_logs

echo
if [ $RC -eq 0 ]; then
    echo "RESULT: PASS ✓  Oxide interoperates with Linux kernel WireGuard (both directions)."
else
    echo "RESULT: FAIL ✗  (see logs above)"
fi
exit $RC
