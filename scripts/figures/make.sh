#!/usr/bin/env bash
# Make the README figures. Needs no root: the measurements run in a private user namespace.
#
#   scripts/figures/make.sh            measure again (about 6 minutes), then draw
#   scripts/figures/make.sh draw       draw from the data in docs/figures/data
#
# Needs python3 with matplotlib and Pillow, ffmpeg, tcpdump, tmux and nft.
set -euo pipefail
cd "$(dirname "$0")/../.."

lab() { unshare -Urnm bash -c 'mount -t tmpfs lab /run && exec python3 "$@"' _ "$@"; }

if [ "${1:-measure}" != draw ]; then
    cargo build --release --locked -p oxide-serverd -p oxide-client -p oxide-control-plane \
        -p oxide-agentd -p oxide-tui
    mkdir -p docs/figures/data
    lab scripts/figures/wire.py
    lab scripts/figures/failover.py off & off=$!
    lab scripts/figures/failover.py on
    wait "$off"
    lab scripts/figures/tui.py
fi
python3 scripts/figures/draw.py
