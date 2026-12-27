"""Record the real oxide-tui, with a real agent, three real servers and real traffic.

tmux runs the program and gives its screen as text with colour codes. This script sends the keys
and writes each changed screen to docs/figures/data/tui.json. draw.py makes the animation.
The delays between the client and the servers are set with netem.
"""

import json
import os
import subprocess
import sys
import time

from lab import BIN, NET, ROOT, Lab

COLS, ROWS = 122, 17
KEYS = [  # (time [s], tmux key, text for the caption)
    (2.0, "K", "K: kill switch on"),
    (4.0, "b", "b: connect to the best server"),
    (14.0, "n", "n: new device key, different server"),
    (25.0, "d", "d: disconnect"),
]
END = 28.0

# The internet host sends data at a rate that changes with time.
SOURCE = """
import socket, threading, time, math
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000)); s.listen()
def feed(c):
    try:
        while True:
            c.sendall(bytes(int(20000 * (1.2 + math.sin(time.time() * 1.3))))); time.sleep(0.02)
    except OSError: pass
while True:
    threading.Thread(target=feed, args=(s.accept()[0],), daemon=True).start()
"""
SINK = """
import socket, sys, time
while True:
    try:
        c = socket.create_connection((sys.argv[1], 9000), timeout=1)
        while c.recv(65536): pass
    except OSError: time.sleep(0.2)
"""

SERVERS = {
    "a": ("tor-1", ["--country", "CA", "--city", "Toronto", "--capacity", "200"], 4, "plain"),
    "b": ("fra-1", ["--country", "DE", "--city", "Frankfurt", "--capacity", "200"], 45, "quic"),
    "c": ("nyc-1", ["--country", "US", "--city", "New York", "--capacity", "200"], 9, "obfs"),
}

with Lab(SERVERS) as lab:
    account = lab.start_control_plane()
    lab.spawn("source", "net", sys.executable, "-c", SOURCE)
    socket = lab.dir / "agent.sock"
    lab.spawn("agent", "cli", BIN / "oxide-agentd", "--socket", socket,
              "--key-file", lab.dir / "device.key", env={**os.environ, "RUST_LOG": "info"})
    time.sleep(2)

    env = {**os.environ, "HOME": str(lab.dir), "TERM": "xterm-256color"}
    tmux = ["ip", "netns", "exec", "cli", "tmux", "-S", str(lab.dir / "tmux.sock"),
            "-f", "/dev/null"]
    subprocess.run([*tmux, "new-session", "-d", "-x", str(COLS), "-y", str(ROWS), "-s", "tui",
                    f"{BIN}/oxide-tui --control-plane {lab.url} --account {account} "
                    f"--socket {socket}"], env=env, check=True)
    subprocess.run([*tmux, "set", "-g", "status", "off"], check=True)
    try:
        time.sleep(2)
        lab.spawn("sink", "cli", sys.executable, "-c", SINK, NET)
        t0, frames, caption, keys = time.time(), [], "", list(KEYS)
        while (t := time.time() - t0) < END:
            if keys and t >= keys[0][0]:
                _, key, caption = keys.pop(0)
                subprocess.run([*tmux, "send-keys", "-t", "tui", key], check=True)
            text = subprocess.run([*tmux, "capture-pane", "-e", "-p", "-t", "tui"],
                                  capture_output=True, text=True, check=True).stdout
            if not frames or [text, caption] != frames[-1][1:]:
                frames.append([round(t, 2), text, caption])
            time.sleep(0.08)
        print(lab.log("agent")[-3000:])
    finally:
        subprocess.run([*tmux, "kill-server"], check=False)

private = [account, str(lab.dir), os.environ.get("USER", "\0"), os.uname().nodename]
assert not any(p in text for _, text, _ in frames for p in private)
(ROOT / "docs/figures/data/tui.json").write_text(
    json.dumps({"cols": COLS, "rows": ROWS, "end": END, "frames": frames}, indent=0) + "\n")
print(len(frames), "screens")
print(frames[len(frames) // 2][1])
