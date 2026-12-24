# Oxide VPN

[![CI](https://github.com/chrismcgale/Oxide_Vpn/actions/workflows/ci.yml/badge.svg?branch=rearchitect-wireguard)](https://github.com/chrismcgale/Oxide_Vpn/actions/workflows/ci.yml)

Oxide is a VPN platform in Rust. It has a WireGuard data plane, a control plane, and
privacy features above the tunnel. The data plane uses
[boringtun](https://github.com/cloudflare/boringtun), so it speaks standard WireGuard
(Noise_IKpsk2, ChaCha20-Poly1305 over UDP). The architecture follows the model of
Mullvad and NordLynx. Linux is the primary platform.

The size is approximately 18,500 lines of Rust in 21 crates, with 186 tests.

## Proof that it works

Unit tests alone do not prove that a VPN works. Oxide has nine live tests. Each test
starts the real daemons in Linux network namespaces with real TUN devices, routes,
and nftables rules. CI runs all nine tests as root on each push.

| Live test | What it proves |
|-----------|----------------|
| `netns-test.sh` | A real handshake. The tunnel carries IPv4 and IPv6. |
| `netns-classic-test.sh` | The exit server hides the client IP (NAT masquerade). |
| `netns-fulltunnel-test.sh` | All traffic goes through the tunnel. The kill switch blocks leaks. |
| `netns-split-test.sh` | Excluded networks go around the tunnel. |
| `netns-reconnect-test.sh` | The always-on supervisor finds a dead link and connects again. |
| `netns-newidentity-test.sh` | "New identity" gives a new device key and a different exit. |
| `netns-ipv6-test.sh` | WireGuard runs over an IPv6 underlay. |
| `netns-rekey-test.sh` | The post-quantum key changes on a live tunnel, and traffic continues. |
| `netns-interop-test.sh` | Oxide connects to Linux kernel WireGuard, in both directions. |

The live tests found six real bugs that the unit tests did not find. For example, a
kill-switch error stopped the data plane, and DAITA dropped every full-size packet.

### Performance

`scripts/netns-bench.sh` measures one TCP stream through the tunnel (release build,
Intel Core Ultra 9 285H, network namespaces on one host, one 5-second run):

| Transport | Throughput | RTT |
|-----------|-----------:|----:|
| No VPN (veth only) | 90 Gbit/s | 0.04 ms |
| `plain` (standard WireGuard) | 1.57 Gbit/s | 0.29 ms |
| `obfs` (anti-DPI) | 1.21 Gbit/s | 0.30 ms |
| `quic` (looks like HTTP/3) | 1.09 Gbit/s | 0.24 ms |
| `daita` (constant-rate cells) | 1.8 Mbit/s | 8.3 ms |

DAITA is slow by design. It sends a fixed-size cell at a fixed rate, so an observer
cannot see bursts. The default rate is approximately 2.3 Mbit/s.

The project page on the portfolio site is
[mcgale.dev: Oxide VPN](https://chrismcgale.github.io/projects/oxide-vpn.html).

## Features

**Classic VPN**
- Full tunnel with NAT exit, split tunnel, and an nftables kill switch.
- DNS leak protection, with support for `systemd-resolved`.
- Always-on reconnect with backoff, and "new identity" (new key and new exit).
- WireGuard over IPv4 and IPv6.

**Control plane**
- Anonymous account numbers with no email and no personal data.
- Device registration, tunnel IP allocation, and live peer updates on the servers.
- Server selection by load and location. Multi-node operation on SQLite or Postgres.
- Server provisioning, an admin API, and Prometheus metrics.

**Privacy and security**
- **Multihop:** an entry relay forwards encrypted traffic to the exit. No single server
  sees your IP address and your destination together.
- **Post-quantum:** an ML-KEM exchange makes the WireGuard preshared key. The key
  changes again on a live tunnel at a set interval.
- **Stealth transports:** an obfuscation layer, TLS mimicry, and QUIC mimicry. If an
  unauthenticated probe connects, the server sends it to a real web server (a decoy).
- **DAITA:** a defense against traffic analysis. Fixed-size cells at a constant or
  adaptive rate, with cover traffic in both directions.
- **Verifiable no-logs:** a seccomp filter makes the server unable to write files. A
  signed build manifest and a hash-chained transparency log identify the deployed build.
- **Mesh:** a peer-to-peer WireGuard network between the devices of one account.

**Clients**
- A CLI, a privileged agent with a Unix-socket API, and a terminal UI (`oxide-tui`).
- An operator console (`oxide-admin-tui`) with fleet status, alerts, and token rotation.

## Limits

- The macOS and Windows backends are scaffolds. They compile, but routing and the kill
  switch are not complete. Only the Linux backend is complete.
- Oxide has no independent security audit. Do not use it to protect a person at risk.
- DAITA throughput is low. It is a research feature.
- The project ran only in test environments, not as a public service.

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
| `obfs`, `mimicry` | Stealth transports. |
| `daita` | Traffic-analysis defense. |
| `pq` | Post-quantum key agreement. |
| `seccomp`, `attest` | Enforced no-logs and build verification. |
