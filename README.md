# Oxide VPN

Oxide is an open-source VPN that you host yourself, written in Rust. It gives you a client, a
server and a control plane, with privacy as the first design goal. The tunnel is standard
WireGuard, through [boringtun](https://github.com/cloudflare/boringtun). Linux is the only platform
with full support.

Oxide has no independent security audit, and it has not operated as a public service. Please review it before you apply it to safety-critical systems.

![Terminal recording of oxide-tui: kill switch on, connect to fra-1, new identity on nyc-1, disconnect](docs/figures/tui.gif)

*The real `oxide-tui` with the agent and three servers in network namespaces, at 2.5x speed. The
delays to the servers are simulated.*

## Features

**Privacy**

- **Accounts without identity.** An account is a random number, with no email and no name.
- **Kill switch.** nftables rules drop IPv4 and IPv6 traffic that goes around the tunnel. They stay
  through a reconnect, an error and a crash. It is off by default (`--kill-switch`).
- **DNS in the tunnel.** A full tunnel changes the resolver to one inside the tunnel
  (`--keep-system-dns` turns this off).
- **Multihop.** An entry relay forwards the encrypted traffic to the exit server (`--exit`).
- **Post-quantum key.** If the server has an ML-KEM-768 key, the tunnel gets a preshared key
  in addition to X25519. The key can rotate.
- **New identity.** One action in the terminal UI makes a new device key and, with automatic selection, changes the
  exit server.

**Networks that block or inspect VPNs**

- `obfs` hides the WireGuard header and the exact packet sizes.
- `quic` puts QUIC-like headers on the packets. `mimic` uses TLS-format records over TCP. Neither
  one is a real QUIC or TLS session.
- DAITA sends cells of one size on a schedule, to hide the traffic pattern. It is slow, and no test
  measures it against a traffic classifier.

**Use and operation**

- Automatic server selection by load and delay, automatic reconnect, and a tunnel MTU that the
  client measures.
- Split tunnel by network address, and a mesh between your own devices.
- A CLI, a terminal UI, and a privileged agent so that the UI needs no root.
- A control plane with an admin API, Prometheus metrics, and SQLite or Postgres.
- An operator console with fleet status, alerts and token rotation.
- Interoperation with Linux kernel WireGuard (`plain` transport).

**Open source.** The client, the server and the control plane are all in this repository, under the
AGPL-3.0-or-later.

## Privacy design

![Diagram of a multihop connection and what each party sees](docs/figures/visibility.svg)

*Diagram of a multihop connection.*

| Party | Your real address | Your account | Destinations and plaintext after the exit |
|-------|:---:|:---:|:---:|
| Local network or ISP | yes | no, with TLS on the control plane | no |
| Server, single hop | yes | no | yes |
| Entry relay, multihop | yes | no | no |
| Exit server, multihop | no | no | yes |
| Control plane | yes, for each request | yes | no |
| Destination | no | no | its own traffic |

The control plane stores the account number, the device keys, the current server of each device,
tunnel addresses and dates. For a mesh device, it also stores the **real endpoint**. It keeps source
addresses for rate limits in memory only. An entry relay can write your address to its log if it
cannot forward a packet. The [threat model](THREAT_MODEL.md) has the full list.

### Limits of the privacy design

- **You must trust the control plane.** It gives the server keys to the client. A malicious one can
  send you to its own server, or remove the post-quantum key without a warning.
- **The control plane serves plain HTTP.** You must put it behind a TLS proxy.
- **The post-quantum seed is static.** A stolen seed and stored ciphertexts give all the preshared
  keys. X25519 still protects the session.
- **A server sees your traffic.** A malicious or seized exit server has the plaintext.
- **Multihop needs independent operators.** An entry and an exit that work together see both ends.
- **Traffic analysis.** An observer of both ends can compare time and volume.
- **Censors can get an account.** Any person can, and each account gets the shared stealth keys.
- **The web still identifies you** through cookies, logins and browser fingerprints.

### Limits of the kill switch and DNS

- A deliberate disconnect (Ctrl-C, SIGTERM, or the TUI) removes the kill switch. A crash does not.
  `sudo oxide-client unblock` removes it. It also blocks DNS, so run `unblock` before you connect
  again to a control plane that has a name.
- One DNS lookup of the control plane occurs before the switch starts. DHCP and ARP are not blocked.
- A virtual machine on a bridge with the physical network does not go through the rules. While the
  switch is active, networks behind the host cannot reach each other through the host.
- Without the switch, traffic uses the normal route during a reconnect, and DHCP can inject routes.
- A NetworkManager setup without `systemd-resolved` can put its own DNS server back.
- Split tunnel and the kill switch do not operate together.

## Quick start

You need Linux with `nftables` and `iproute2`, a stable Rust toolchain, and a TLS proxy.
`vpn.example.com` and `203.0.113.10` are placeholders.

```bash
cargo build --release

# Control plane. Point the TLS proxy at it, and keep the token secret.
export OXIDE_ADMIN_TOKEN=$(openssl rand -hex 32)
target/release/oxide-control-plane serve --trusted-proxy 127.0.0.1

# Server host, with the same OXIDE_ADMIN_TOKEN. This writes server.toml.
target/release/oxide-serverd provision --control-plane https://vpn.example.com \
    --id ca-1 --endpoint 203.0.113.10:51820 --nat-egress auto --pq
sudo target/release/oxide-serverd up --config server.toml

# Client. The first command prints your account number.
target/release/oxide-client account --control-plane https://vpn.example.com
sudo target/release/oxide-client connect --control-plane https://vpn.example.com \
    --account <number> --kill-switch
```

**Run a DNS resolver on the tunnel address of the server** (`10.8.0.1` here). Oxide has none, and
without one the clients cannot resolve names. The server asks for new devices every 15 s, so the first
handshake can take that long.

For the terminal UI, run `oxide-agentd` as root and add your user to the group `oxide`
(`sudo groupadd oxide`, then `sudo usermod -aG oxide <user>`). A member of this group can send all
traffic of the host to a server of their choice.

The config templates for a setup without a control plane are in [`configs/`](configs/). Before an
upgrade, read the [upgrade checks](docs/reference.md#upgrade-from-an-older-version).

## How it works

![Block diagram of the path of one packet through the client](docs/figures/packet_path.svg)

*Diagram. The path of one outgoing packet through the client. The kill switch is optional too.*

The client registers a device key with the control plane and gets a server. The WireGuard engine
then sends the packets directly to that server, or through an entry relay. The control plane does
not carry traffic. Each server asks it for the list of peers.

![State diagram: the kill switch is active from connect to disconnect](docs/figures/kill_switch.svg)

*Diagram. With `--kill-switch`, the rules stay active in all states in the grey area.*

![Path of each packet when the first server stops, without and with the kill switch](docs/figures/failover.svg)

*One run for each panel, in network namespaces. The client sends one packet each 0.1 s, and the
first server stops at 20 s. WireGuard finds the dead link after approximately 100 s. Without the
kill switch, 10 packets then leave directly.*

The [reference](docs/reference.md) has each feature with its limit, the packet measurements, the
throughput table and the code layout.

## Limits

- **Platform.** The macOS and Windows backends compile, but routing and the kill switch are not done.
- **IPv4.** The control plane gives only IPv4 addresses. A full tunnel makes the IPv6 default route
  unreachable. Networks on the local link stay direct.
- **Reconnect time.** WireGuard needs up to 150 s to show that an active link is dead.
- **Speed.** On one host, `plain` gave 2.9 Gbit/s and kernel WireGuard 4.6 Gbit/s (median of five
  runs, [conditions](docs/reference.md#performance)). DAITA gave 2.2 Mbit/s. A first test between real
  machines was much slower; a second test there led to [one more correction, which is not tested there](docs/reference.md#a-long-path).
- **Disk-write filter.** The optional server filter has known gaps and does not contain a
  compromised server.
- **Build manifests.** A signed manifest does not prove what a server runs, and no client checks it.
- **Abuse.** Rate limits only slow a person down. With the default limits, one address can use all
  addresses of a `/24` server in 4 days.

## Tests

[![CI](https://github.com/chrismcgale/oxideVpn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/chrismcgale/oxideVpn/actions/workflows/ci.yml)

`cargo test --workspace` needs no root. CI also runs live tests with the real daemons in Linux
network namespaces. [scripts/README.md](scripts/README.md) describes each test and its limits.

## Licence

Copyright (C) 2026 Chris McGale.

Oxide VPN is free software under the GNU Affero General Public License, version 3 or later. See
[LICENSE](LICENSE). If you change it and let users use it through a network, you must offer them your
source code.

Project page: [mcgale.dev: Oxide VPN](https://chrismcgale.github.io/projects/oxide-vpn.html).
