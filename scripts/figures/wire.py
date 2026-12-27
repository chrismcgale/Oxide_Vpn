"""Measure what an observer sees on the underlay: the size and time of each packet that the client
sends, for each UDP transport and the same offered traffic. Writes docs/figures/data/wire.csv."""

import csv
import signal
import struct
import subprocess
import sys
import time

from lab import BIN, ROOT, SERVERS, Lab

MODES = {
    "none": None,
    "plain": 'transport = "plain"',
    "obfs": 'transport = "obfs"',
    "quic": 'transport = "quic"',
    "daita": 'transport = "obfs"\ndaita = true',
}

# 50 packets/s in 2 bursts, with UDP payloads of 40 to 1392 bytes (fixed seed), after 1 s of silence.
SENDER = """
import random, socket, sys, time
r = random.Random(1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
t0 = time.time()
for start in (1.0, 5.0):
    for i in range(100):
        time.sleep(max(0, t0 + start + i / 50 - time.time()))
        s.sendto(bytes(r.randint(40, 1392)), (sys.argv[1], 9))
"""


def read_pcap(path):
    """Yield (time, IPv4 total length) for each packet."""
    data = path.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1", "expected a little-endian microsecond pcap"
    at = 24
    while at + 16 <= len(data):
        sec, usec, n, _ = struct.unpack_from("<IIII", data, at)
        frame = data[at + 16:at + 16 + n]
        at += 16 + n
        if frame[12:14] == b"\x08\x00":
            yield sec + usec / 1e6, struct.unpack_from(">H", frame, 16)[0]


def measure(mode, extra):
    with Lab({"a": ("a", [], 0)}) as lab:
        target = SERVERS["a"]
        if extra is not None:
            target = "10.8.0.1"
            (sk, spk), (ck, cpk) = lab.keypair(), lab.keypair()
            shared, _ = lab.keypair()
            if mode != "plain":
                extra += f'\nobfuscation_key = "{shared}"'
            (lab.dir / "s.toml").write_text(f"""
[interface]
private_key = "{sk}"
address = "10.8.0.1/24"
listen_port = 51820
{extra}
[[peer]]
public_key = "{cpk}"
allowed_ips = ["10.8.0.2/32"]
""")
            (lab.dir / "c.toml").write_text(f"""
[interface]
private_key = "{ck}"
address = "10.8.0.2/24"
mtu = 1420
{extra}
[[peer]]
public_key = "{spk}"
endpoint = "{SERVERS['a']}:51820"
allowed_ips = ["10.8.0.0/24"]
""")
            lab.spawn("s", "a", BIN / "oxide-serverd", "up", "--config", lab.dir / "s.toml")
            time.sleep(1)
            lab.spawn("c", "cli", BIN / "oxide-client", "up", "--config", lab.dir / "c.toml")
            time.sleep(1)
            subprocess.run(["ip", "netns", "exec", "cli", "ping", "-c", "3", "-W", "2", target],
                           check=True, stdout=subprocess.DEVNULL)
            time.sleep(1)
        pcap = lab.dir / "x.pcap"
        cap = lab.spawn("cap", "rtr", "tcpdump", "-Z", "root", "-i", "to-cli", "-Q", "in",
                        "-s", "64", "-U", "-w", pcap, "udp or tcp or (ip[6:2] & 0x1fff != 0)")
        lab.wait_log("cap", "listening on", 10)
        t0 = time.time()
        lab.spawn("send", "cli", sys.executable, "-c", SENDER, target).wait()
        time.sleep(max(0, t0 + 8.5 - time.time()))
        cap.send_signal(signal.SIGTERM)
        cap.wait()
        return [(mode, round(t - t0, 5), n) for t, n in read_pcap(pcap) if t - t0 <= 8]


rows = [row for mode, extra in MODES.items() for row in measure(mode, extra)]
with open(ROOT / "docs/figures/data/wire.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["mode", "time_s", "ip_bytes"])
    w.writerows(rows)
for mode in MODES:
    sizes = [n for m, _, n in rows if m == mode]
    print(f"{mode:6} {len(sizes):5} packets, {len(set(sizes)):4} sizes, max {max(sizes)}")
