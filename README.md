# Oxide VPN

[![CI](https://github.com/chrismcgale/Oxide_Vpn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/chrismcgale/Oxide_Vpn/actions/workflows/ci.yml)

Oxide is a VPN platform in Rust. It has a WireGuard data plane, a control plane, and
privacy features above the tunnel. The data plane uses
[boringtun](https://github.com/cloudflare/boringtun), so it speaks standard WireGuard
(Noise_IKpsk2, ChaCha20-Poly1305 over UDP). The architecture follows the model of
Mullvad and NordLynx. Linux is the primary platform.

![Terminal recording of oxide-tui: kill switch on, connect to fra-1, new identity on nyc-1, disconnect](docs/figures/tui.gif)

*The real `oxide-tui` with the agent and three servers in network namespaces, at 2.5x speed. The
keys are below the screen. The delays to the servers are simulated.*

The size is approximately 24,500 lines of Rust in 21 crates, with 246 tests that need no root.
Oxide has no independent security audit. Do not use it to protect a person at risk.
[THREAT_MODEL.md](THREAT_MODEL.md) says what it protects, from whom, and what it stores.

## What the tests check

The unit and loopback tests run the engine, the control plane and the reconnect loop in one
process. The live tests start the real daemons in Linux network namespaces, with real TUN
devices, routes and nftables rules. They need root, and CI runs them.

| Live test | What it checks |
|-----------|----------------|
| `netns-test.sh` | A handshake, and IPv4 and IPv6 packets through the tunnel. |
| `netns-classic-test.sh` | The internet host sees the server address, not the client address. |
| `netns-fulltunnel-test.sh` | The IPv4 default route uses the tunnel. The kill switch blocks a ping around it. |
| `netns-split-test.sh` | Excluded networks go around the tunnel. |
| `netns-reconnect-test.sh` | The client finds that one server does not answer, and tries again. |
| `netns-leak-test.sh` | Server A dies and traffic continues through server B. A capture of the client's underlay fails on any packet, IPv4 or IPv6, that is not permitted. |
| `netns-newidentity-test.sh` | "New identity" gives a new device key and, with automatic selection, a different exit. |
| `netns-ipv6-test.sh` | WireGuard runs over an IPv6 underlay. |
| `netns-rekey-test.sh` | The post-quantum key changes on a live tunnel, with a 2 s server poll. |
| `netns-interop-test.sh` | Oxide connects to Linux kernel WireGuard, in both directions. |

Multihop, mesh, post-quantum, DAITA and each stealth transport have loopback tests with real
handshakes. The decoy and the seccomp filter have tests of their own. Of these features, only
post-quantum and `mimic` also have a live test.

### Failover

![Path of each packet when the first server stops, without and with the kill switch](docs/figures/failover.svg)

*The client sends one packet each 0.1 s, and the first server stops at 20 s (dashed line). The
receiver finds the path from the source address. WireGuard finds the dead link after approximately
100 s. Without the kill switch, 10 packets then leave directly, before the second tunnel starts.
One run for each panel, in network namespaces.*

### Performance

`scripts/netns-bench.sh` measures one TCP stream through the tunnel. The table gives the median and
the range of five 5-second runs. The conditions: a release build on 8 performance and efficiency
cores of an Intel Core Ultra 9 285H, Linux 7.3.9, two network namespaces on one host, and a Python
sender. Thus the numbers compare the transports. They do not predict the speed of a real network.

| Transport | Throughput, median | Range | RTT |
|-----------|-------------------:|------:|----:|
| No VPN (veth only) | 93 Gbit/s | 88 to 94 | 0.04 ms |
| Linux kernel WireGuard, for comparison | 4.6 Gbit/s | 1.9 to 4.7 | 0.52 ms |
| `plain` (standard WireGuard) | 2.9 Gbit/s | 2.9 to 3.1 | 0.39 ms |
| `obfs` (obfuscated UDP) | 2.4 Gbit/s | 2.3 to 2.4 | 0.40 ms |
| `quic` (QUIC-like headers) | 1.9 Gbit/s | 1.7 to 1.9 | 0.44 ms |
| `daita` (constant-rate cells) | 2.2 Mbit/s | 2.2 to 2.2 | 7.5 ms |

![Size and time of each packet on the wire, for five cases with the same traffic](docs/figures/wire_time.svg)

*What an observer sees between the client and the server. The traffic is the same in all panels:
two bursts of 100 UDP packets with random sizes. `obfs` and `quic` keep the times. DAITA sends
cells also when there is no traffic. One run for each panel.*

![Cumulative distribution of the packet sizes on the wire](docs/figures/wire_cdf.svg)

*The sizes in the same runs. `plain` adds 60 bytes to each packet, so the size stays visible.
`obfs` and `quic` round it up to six steps. The largest `quic` packets do not fit in 1500 bytes,
so each one also gives a fragment of 29 bytes. With DAITA all packets have one size.*

DAITA is slow by design. It sends a fixed-size cell at a fixed rate, so the packet rate does not
follow the traffic. The default rate is approximately 2.3 Mbit/s. A packet that waits
more than 200 ms for a cell is dropped, so that a full tunnel does not add seconds of delay.

The project page on the portfolio site is
[mcgale.dev: Oxide VPN](https://chrismcgale.github.io/projects/oxide-vpn.html).

## Features and their limits

### Tunnel and routing

| Feature | What it does | Limit |
|---------|--------------|-------|
| Full tunnel | IPv4 goes to the server, which applies NAT. A client can use the internet and the DNS service of the server. It cannot use the private networks of the server, its other services, or other clients (`[nat] allow` and `client_to_client` permit them). | The control plane gives only IPv4 addresses. The client makes the IPv6 default route unreachable, so IPv6 does not go around the tunnel. Networks on the local link stay direct. |
| Kill switch (`--kill-switch`) | An nftables rule set drops all other IPv4 and IPv6 traffic that the host sends or routes (containers, virtual machines behind NAT). It is active before the first request and across each reconnect, server change, error and crash. | Off by default. Without it, traffic uses the normal route during a reconnect. The first DNS lookup of the control plane occurs before it starts. DHCP and ARP are not blocked. A virtual machine on a bridge with the physical network does not go through the rules. While the switch is active, networks behind the host cannot reach each other through the host. |
| Reconnect | A new server after a lost link, with backoff. The client chooses the lowest load, and then the shortest delay. With multihop the exit stays, and the client changes the entry. The device key can stay the same. | WireGuard needs up to 150 s to show that an active link is dead. The kill switch blocks the delay probes, so with it the first of the equal servers is used. |
| DNS | A full tunnel always changes the resolver, through `systemd-resolved` or `/etc/resolv.conf`, to the DNS address of the server. | If the operator gives no DNS address, the client uses the tunnel address of the server. DNS fails if there is no resolver, but it does not leak. `--keep-system-dns` turns this off. A NetworkManager setup without `systemd-resolved` can put its own server back. |
| Split tunnel | Include or exclude networks. | By address, not by application. Not with the kill switch. |

![State diagram: the kill switch is active from connect to disconnect](docs/figures/kill_switch.svg)

*Diagram. With `--kill-switch`, the rules stay active in all states in the grey area.*

A deliberate disconnect removes the kill switch: Ctrl-C, SIGTERM, or a disconnect in the TUI.
After a crash it stays, and `sudo oxide-client unblock` removes it. It also blocks DNS. Thus, if the
control plane has a name, use `unblock` before you connect again.

A crash without the kill switch can also stop your connection: `/etc/resolv.conf` can keep the DNS
address of the tunnel. The next `connect` restores the routes and the DNS configuration. To restore
them without a new connection, use `sudo oxide-client unblock`.

### Control plane

Accounts are random numbers, with no email and no name. The control plane registers devices,
gives tunnel addresses, and selects a server by load and location. It has an admin API and
Prometheus metrics. It uses SQLite, or Postgres if more than one node shares the database.

- It serves plain HTTP. Put it behind a TLS proxy, because it is the root of trust for the server
  keys. Start it with `--trusted-proxy <proxy address>`. Without this option, all clients behind the
  proxy share the limits of 60 requests each minute, 10 new accounts each hour and 64 new devices
  each day. For the VPN servers, the limit applies only to requests that fail.
- An account can have 16 VPN devices and 32 mesh devices. A device with no use for 30 days goes
  away. `oxide-client remove-devices` removes devices immediately.
- It knows the account, the devices, the current server and the source address of each request.
- Oxide writes its secret files (a provisioned `server.toml`, device keys, the SQLite file) with mode
  0600. They are not encrypted. For a file that you make yourself, Oxide gives a warning if other
  users can read it.
- A server needs an IP address as its endpoint, not a name. `add-server` refuses a name, a bad key
  and a transport without its key. At the start, the control plane gives a warning for each old
  server that clients cannot use.
- Oxide has no DNS resolver. Run one on the tunnel address of each server, or give a different
  address with `add-server --dns`. Without a resolver, the clients cannot resolve names.

### Privacy features

![Diagram of a multihop connection and what each party sees](docs/figures/visibility.svg)

*Diagram. What each party sees in a multihop connection. With one server, that server sees both the
client address and the traffic.*

| Feature | What it does | Limit |
|---------|--------------|-------|
| Multihop | An entry relay forwards encrypted UDP to the exit. The entry does not see the destination, and the exit does not see your address. | An entry and an exit that work together see both. The control plane knows the pair. It does not carry `mimic`. |
| Post-quantum | An ML-KEM-768 secret becomes the WireGuard preshared key, in addition to X25519. The key can rotate on a live tunnel. | On only if the server has a key, and the client does not warn if it has none. The server key is static, so a stolen seed and stored ciphertexts give all the keys. The old key stays usable for up to 60 s during a rotation, so that traffic does not stop. |
| `obfs` | Hides the WireGuard header and the exact packet sizes. | The result is a flow of random bytes, which a filter can block. |
| `quic` | Puts QUIC-like headers on UDP packets. An unauthenticated probe gets no answer, or the answer of a decoy server. | A QUIC parser can tell that it is not QUIC. The decoy is off by default. A full-size packet is more than 1500 bytes and fragments. |
| `mimic` | Puts the tunnel in TLS-format records over TCP. | It is not a TLS session, and an active probe can tell. |
| DAITA | Sends cells of one size at a constant or adaptive rate, in both directions. | Not measured against a traffic classifier. The endpoints and the duration stay visible. |
| No disk writes | A seccomp filter denies the usual calls that open a file for writing. | Off by default. It is a deny list with known gaps, so it does not contain a compromised server. |
| Build identity | `oxide-serverd manifest` signs the hash of its own binary. A library checks manifests and a hash-chained log. | No client checks it. It does not prove what a server runs. |
| Mesh | A WireGuard network between the devices of one account. | The control plane stores the real endpoint of each device. |

The stealth transports share one key for all clients of a server, and each account gets that key.
Any person can make an account, so a censor can find the servers.

### Clients

- A CLI, a privileged agent with a Unix-socket API, and a terminal UI (`oxide-tui`). The terminal
  UI needs no root if the user is in the group `oxide` (`sudo groupadd oxide`, then
  `sudo usermod -aG oxide <user>`). Without the group, only root can use the agent. A member can
  send all traffic of the host to a server of their choice.
- An operator console (`oxide-admin-tui`) with fleet status, alerts, and token rotation.
- Linux only. The macOS and Windows backends compile, but routing and the kill switch are not done.

The project ran only in test environments, not as a public service.

## Quick start

```bash
cargo build
cargo test --workspace

# Make a key pair. The format is the same as "wg genkey" and "wg pubkey".
cargo run -p oxide-serverd -- genkey

# Run a live test (root is necessary for network namespaces).
sudo bash scripts/netns-classic-test.sh

# Measure throughput for each transport.
sudo bash scripts/netns-bench.sh

# Measure and draw the figures again (no root, approximately 6 minutes).
scripts/figures/make.sh
```

The config templates are in `configs/`. The operations runbook is
`.claude/skills/oxide-vpn/SKILL.md`. The plan is `PLAN.md`.

## Architecture

```
 oxide-tui ──unix socket──► oxide-agentd ─┐
 oxide-client (CLI) ───────────────────────┤ client-core ─► wg-core (boringtun engine)
                                           │                 ├─ transports: plain · obfs · TLS · QUIC
                 control-client ◄── HTTP ──┤                 ├─ daita (cell shaper)
                       ▲                   │                 └─ pq (ML-KEM PSK)
                       │                   └─ oxide-net ─► net-linux | net-macos | net-windows
 control-plane (axum, SQLite | Postgres)
                       │
 oxide-serverd ── polls peers, sends heartbeats ── wg-core + relay + seccomp + attest
```

![Block diagram of the path of one packet through the client](docs/figures/packet_path.svg)

*Diagram. The path of one outgoing packet through the client. The kill switch is optional too.*

| Crate | Role |
|-------|------|
| `wg-core` | The tunnel engine on boringtun. Peers change at runtime. No OS code. |
| `common` | Key types, TOML config, errors, account numbers, API types. |
| `control-plane` | Accounts, devices, servers, selection, multihop, mesh (axum). |
| `control-client` | HTTP client for the control-plane API. |
| `client-core` | Shared client logic: resolve, connect, reconnect, rekey. |
| `oxide-serverd` | Server daemon, with static peers or control-plane peers. |
| `oxide-client` | Client CLI. |
| `oxide-agentd` | Privileged agent that owns the tunnel. |
| `oxide-tui`, `oxide-admin-tui` | Terminal UIs for users and operators (ratatui). |
| `net`, `net-linux`, `net-macos`, `net-windows` | OS backends: TUN, routes, NAT, DNS, kill switch. |
| `relay` | UDP relay for multihop entry servers. |
| `obfs`, `mimicry` | Transports that change the outer format. |
| `daita` | Fixed-size cells at a shaped rate. |
| `pq` | Post-quantum key agreement. |
| `seccomp`, `attest` | The filter for disk writes, and signed build manifests. |

## Licence

Copyright (C) 2026 Chris McGale.

Oxide VPN is free software under the GNU Affero General Public License, version 3 or later. See [LICENSE](LICENSE). If you change it and let users use it through a network, you must offer them your source code.
