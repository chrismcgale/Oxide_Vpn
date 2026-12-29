"""A small VPN laboratory in network namespaces, for the README figures.

It needs no root: `make.sh` starts it in a new user, network and mount namespace. All addresses
are documentation addresses (RFC 5737), and all keys are made for one run and then deleted.

    cli 192.0.2.2 --- rtr --- a, b, c 198.51.100.{2,18,34}   (oxide-serverd, NAT)
                       |  \\-- net 203.0.113.2                (the "internet")
                       \\----- control plane 192.0.2.129
"""

import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "target" / "release"
CP = "192.0.2.129"
NET = "203.0.113.2"
CLIENT = "192.0.2.2"
SERVERS = {"a": "198.51.100.2", "b": "198.51.100.18", "c": "198.51.100.34"}


def sh(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, text=True,
                          capture_output=True, **kw).stdout


class Lab:
    def __init__(self, servers):
        self.dir = Path(tempfile.mkdtemp(prefix="oxide-lab-"))
        self.procs = {}
        # name -> (id, extra add-server flags, one-way delay [ms], transport). A transport other than
        # None also turns on post-quantum.
        self.servers = {k: (*v, None)[:4] for k, v in servers.items()}

    def __enter__(self):
        self._links()
        return self

    def __exit__(self, *_):
        for p in self.procs.values():
            if p.poll() is None:
                p.kill()
            p.wait()
        for ns in self.namespaces:
            subprocess.run(["ip", "netns", "del", ns], check=False)
        shutil.rmtree(self.dir)

    def spawn(self, name, ns, *cmd, **kw):
        log = open(self.dir / f"{name}.log", "w")
        kw.setdefault("stdout", log)
        self.procs[name] = subprocess.Popen(
            ["ip", "netns", "exec", ns, *map(str, cmd)], stderr=log, text=True, **kw)
        return self.procs[name]

    def log(self, name):
        return re.sub(r"\x1b\[[0-9;]*m", "", (self.dir / f"{name}.log").read_text())

    def wait_log(self, name, pattern, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if re.search(pattern, self.log(name)):
                return
            time.sleep(0.05)
        raise TimeoutError(f"{name}: no '{pattern}' in:\n{self.log(name)[-3000:]}")

    def _links(self):
        self.namespaces = ["cli", "rtr", "net", *self.servers]
        for ns in self.namespaces:
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
        hosts = {"cli": CLIENT, "net": NET, **{s: SERVERS[s] for s in self.servers}}
        for ns, addr in hosts.items():
            head, last = addr.rsplit(".", 1)
            gw = f"{head}.{int(last) - 1}"
            sh("ip", "link", "add", "eth0", "netns", ns, "type", "veth",
               "peer", "name", f"to-{ns}", "netns", "rtr")
            sh("ip", "-n", ns, "addr", "add", f"{addr}/28", "dev", "eth0")
            sh("ip", "-n", "rtr", "addr", "add", f"{gw}/28", "dev", f"to-{ns}")
            sh("ip", "-n", ns, "link", "set", "eth0", "up")
            sh("ip", "-n", "rtr", "link", "set", f"to-{ns}", "up")
            sh("ip", "-n", ns, "route", "add", "default", "via", gw)
        for s, (_, _, delay, _) in self.servers.items():
            if delay:
                for ns, dev in ((s, "eth0"), ("rtr", f"to-{s}")):
                    sh("ip", "netns", "exec", ns, "tc", "qdisc", "add", "dev", dev, "root",
                       "netem", "delay", f"{delay}ms")
        sh("ip", "-n", "rtr", "addr", "add", f"{CP}/32", "dev", "lo")
        sh("ip", "netns", "exec", "rtr", "sysctl", "-qw", "net.ipv4.ip_forward=1")

    def keypair(self):
        private = sh(BIN / "oxide-serverd", "genkey").strip()
        return private, sh(BIN / "oxide-serverd", "pubkey", input=private).strip()

    def start_control_plane(self):
        """Register each server, then start the control plane and the servers."""
        db, self.url = self.dir / "cp.db", f"http://{CP}:8080"
        cp = BIN / "oxide-control-plane"
        for i, (s, (sid, flags, _, transport)) in enumerate(self.servers.items()):
            private, public = self.keypair()
            extra = ""
            if transport:
                shared, _ = self.keypair()
                seed, pq_public = re.findall(r"[A-Za-z0-9+/=]{80,}",
                                             sh(BIN / "oxide-serverd", "pq-genkey"))
                extra = f'transport = "{transport}"\npq_private_seed = "{seed}"'
                flags = [*flags, "--pq-public-key", pq_public, "--transport", transport]
                if transport != "plain":
                    extra += f'\nobfuscation_key = "{shared}"'
                    flags += ["--obfuscation-key", shared]
            out = sh(cp, "--db", db, "add-server", "--id", sid, "--public-key", public,
                     "--endpoint", f"{SERVERS[s]}:51820", "--cidr", f"10.{81 + i}.0.0/24", *flags)
            token = re.search(r"auth_token:\s*(\S+)", out).group(1)
            (self.dir / f"{s}.toml").write_text(f"""
[interface]
private_key = "{private}"
address = "10.{81 + i}.0.1/24"
listen_port = 51820
{extra}
[nat]
egress = "eth0"
allow = ["10.0.0.0/8"]
[control_plane]
url = "{self.url}"
server_id = "{sid}"
token = "{token}"
poll_interval_secs = 2
""")
        self.spawn("cp", "rtr", cp, "--db", db, "serve", "--listen", f"{CP}:8080")
        time.sleep(1)
        for s in self.servers:
            self.spawn(s, s, BIN / "oxide-serverd", "up", "--config", self.dir / f"{s}.toml",
                       env={**os.environ, "RUST_LOG": "info"})
        time.sleep(3)
        out = sh("ip", "netns", "exec", "cli", BIN / "oxide-client", "account",
                 "--control-plane", self.url)
        return re.sub(r"\D", "", out)
