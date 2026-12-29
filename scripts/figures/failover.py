"""Measure where the traffic goes when a server dies, without and with the kill switch.

The client sends one numbered UDP packet every 100 ms to the internet host, which records the
source address. The source tells the path: server a, server b, or the client itself (a leak).
Writes docs/figures/data/failover-{off,on}.csv. Usage: failover.py off|on
"""

import csv
import sys
import time

from lab import BIN, CLIENT, NET, ROOT, SERVERS, Lab

KILL_AT, SECONDS = 20.0, 260.0

RECEIVER = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9))
print("ready", flush=True)
while True:
    data, (src, _) = s.recvfrom(100)
    print(data.decode(), src, flush=True)
"""

mode = sys.argv[1]
flags = ["--country", "XA"]
with Lab({"a": ("a", flags, 0), "b": ("b", flags, 0)}) as lab:
    account = lab.start_control_plane()
    lab.spawn("recv", "net", sys.executable, "-c", RECEIVER)
    lab.wait_log("recv", "ready", 5)
    ks = ["--kill-switch"] if mode == "on" else []
    lab.spawn("cli", "cli", BIN / "oxide-client", "connect", "--control-plane", lab.url,
              "--account", account, "--key-file", lab.dir / "device.key", "--keep-system-dns", *ks)
    lab.wait_log("cli", "default route swung into tunnel", 30)
    time.sleep(2)

    sender = ("import socket, sys, time\n"
              "t0 = float(sys.argv[2]); n = int(sys.argv[3])\n"
              "for i in range(n):\n"
              "    time.sleep(max(0, t0 + i / 10 - time.time()))\n"
              "    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
              "    try: s.sendto(str(i).encode(), (sys.argv[1], 9))\n"
              "    except OSError: pass\n"
              "    s.close()\n")
    t0 = time.time()
    n = int(SECONDS * 10)
    send = lab.spawn("send", "cli", sys.executable, "-c", sender, NET, t0, n)
    time.sleep(KILL_AT)
    paths = {CLIENT: "direct", SERVERS["a"]: "first", SERVERS["b"]: "second"}
    current = lab.log("recv").splitlines()[-1].split()[1]
    if current == SERVERS["b"]:
        paths[SERVERS["a"]], paths[SERVERS["b"]] = "second", "first"
    lab.procs["a" if current == SERVERS["a"] else "b"].kill()
    send.wait()
    time.sleep(1)
    seen = {int(i): paths[src] for i, src in
            (line.split() for line in lab.log("recv").splitlines()[1:])}
    rows = [(i / 10, seen.get(i, "lost")) for i in range(n)]
    print(lab.log("cli")[-2500:])

with open(ROOT / f"docs/figures/data/failover-{mode}.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["sent_s", "path"])
    w.writerows(rows)
last = None
for t, path in rows:
    if path != last:
        print(f"{t:6.1f} s  {path}")
    last = path
