# Oxide VPN reference

This file gives the details behind the [README](../README.md): each feature and its limit, the
rules for operators, the measurements and the code layout. The
[threat model](../THREAT_MODEL.md) says what Oxide protects and what it stores.

## Upgrade from an older version

Do these checks before you upgrade:

- **DNS.** Each server needs a DNS resolver (for example `unbound`) on its tunnel address. As an
  alternative, give a different address with `add-server --dns`. Without one, the clients cannot
  resolve names. This also applies to a server from `provision`.
- **TLS proxy.** Start the control plane with `serve --trusted-proxy <proxy address>`. Without it,
  all clients behind the proxy share one set of rate limits.
- **NAT.** On a server with `[nat]`, clients can use only the internet, ICMP and the DNS port of the
  server. To permit more, set `allow = [CIDR, ...]` or `client_to_client = true`. A client DNS
  server with a private address on a different host must be in `allow`.
- **Server endpoints.** `add-server` refuses a name. Read the warnings of the first `serve` start:
  it lists old servers that clients cannot use.
- **Server choice.** Upgrade the control plane, or a client counts its own device as load.
- **MTU.** Remove `mtu = 1420` from old configuration files, or the daemons do not measure. Upgrade
  the servers first. A client cannot measure the path to an old server and uses 1380.
- **Firewall.** A probe uses only the UDP port of the server. No new rule is necessary.
- **Mesh.** Upgrade the mesh clients less than 30 days after you upgrade the control plane. An old
  client does not renew its device, and the device then goes away.
- **Agent.** Its socket is for root and the group `oxide`.

## Features and their limits

### Tunnel and routing

| Feature | What it does | Limit |
|---------|--------------|-------|
| Full tunnel | IPv4 goes to the server, which applies NAT. A client can use the internet and the DNS service of the server. It cannot use the private networks of the server, its other services, or other clients (`[nat] allow` and `client_to_client` permit them). | The control plane gives only IPv4 addresses. The client makes the IPv6 default route unreachable, so IPv6 does not go around the tunnel. Networks on the local link stay direct. |
| Kill switch (`--kill-switch`) | An nftables rule set drops all other IPv4 and IPv6 traffic that the host sends or routes (containers, virtual machines behind NAT). It is active before the first request and across each reconnect, server change, error and crash. | Off by default. Without it, traffic uses the normal route during a reconnect. The first DNS lookup of the control plane occurs before it starts. DHCP and ARP are not blocked. A virtual machine on a bridge with the physical network does not go through the rules. While the switch is active, networks behind the host cannot reach each other through the host. |
| Reconnect | A new server after a lost link, with backoff. The client chooses the lowest load, and then the shortest delay. With multihop the exit stays, and the client changes the entry. The device key can stay the same. | WireGuard needs up to 150 s to show that a link is dead. The delay is measured with a probe on the UDP port and with a TCP connect. A server with `obfs` or `quic` answers only the TCP connect, so a firewall that drops TCP hides its delay, and the first of the equal servers is used. The kill switch blocks the probes, with the same result. The load comes before the delay. The load does not count the device of this client, but it counts your other devices: one of them on the near server can move this client to a far server. A device with no session makes its old server look one peer lighter. An old control plane counts the device of this client also. |
| Tunnel MTU | Without `mtu` or `--mtu`, the client sends probes of full-size packets to the server and uses the largest size that comes back, up to 1420. The server uses the MTU of the link of its default route, less 80. | If no probe comes back (an older server, kernel WireGuard, a mesh), the client uses 1380 or less. `mimic` and DAITA use the link of the client only. A DAITA cell does not fit a path of 1460 and fragments. The server does not measure the path to a client. |
| DNS | A full tunnel always changes the resolver, through `systemd-resolved` or `/etc/resolv.conf`, to the DNS address of the server. | If the operator gives no DNS address, the client uses the tunnel address of the server. DNS fails if there is no resolver, but it does not leak. `--keep-system-dns` turns this off. A NetworkManager setup without `systemd-resolved` can put its own server back. |
| Split tunnel | Include or exclude networks. | By address, not by application. Not with the kill switch. |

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

## Measurements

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

![Size and time of each packet on the wire, for five cases with the same traffic](figures/wire_time.svg)

*What an observer sees between the client and the server. The traffic is the same in all panels:
two bursts of 100 UDP packets with random sizes. `obfs` and `quic` keep the times. DAITA sends
cells also when there is no traffic. One run for each panel.*

![Cumulative distribution of the packet sizes on the wire](figures/wire_cdf.svg)

*The sizes in the same runs. `plain` adds 60 bytes to each packet, so the size stays visible.
`obfs` and `quic` round it up to six steps. The largest `quic` packets do not fit in 1500 bytes,
so each one also gives a fragment of 29 bytes. With DAITA all packets have one size.*

DAITA is slow by design. It sends a fixed-size cell at a fixed rate, so the packet rate does not
follow the traffic. The default rate is approximately 2.3 Mbit/s. A packet that waits
more than 200 ms for a cell is dropped, so that a full tunnel does not add seconds of delay.

### A long path

A test on virtual machines in Google Cloud (2026-12-29, commit `ff23b3e`, one TCP stream, one run)
gave 18 Mbit/s up and 48 Mbit/s down through Oxide, and 321 and 233 through kernel WireGuard. The
main cause was the UDP receive buffer of 212 KB: bursts were lost, and TCP slowed down. The daemons
now ask for 8 MiB. With `CAP_NET_ADMIN` the kernel gives it also above `net.core.rmem_max`. On the
same machines, 8 MiB buffers gave 138 up and 168 down.

A second test (2026-12-29, commit `c9d6e5e`, median of three runs) found the next limit: the
transmit queue of the TUN device, 500 packets on Linux, dropped bursts. The new program gave 131 up
and 215 down on a path with a 65 ms round trip. With the queue set to 10000 by hand, it gave 317 and
312, and kernel WireGuard gave 337 and 246. On a path with 229 ms, one stream gave only 84 and 85.
Four streams gave 338 and 351. The probable limit there is the TCP window of the test hosts. The
daemons on Linux now set the queue to 10000. This code has not been tested on real machines. On
macOS and Windows the queue is not changed.

Not measured on real machines: the queue of 10000 as the code sets it, and the server choice
without the own device. The cause of the limit of one stream on the long path is not confirmed.

`scripts/netns-wan-bench.sh` repeats the fault on one host: 32 ms delay in each direction,
400 Mbit/s, an MTU of 1460, and both ends on one CPU core. The table gives medians in Mbit/s. The host had other load. The range for the old
program shows two series of runs.
These figures do not predict the result on real machines.

| One CPU core, simulated path | Up | Down |
|------------------------------|---:|-----:|
| Kernel WireGuard | 320 | 317 |
| `plain` before the change | 45 to 250 | 33 to 192 |
| `plain` with the change | 323 | 320 |

## Code layout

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
| `obfs`, `mimicry` | Transports that change the outer format. |
| `daita` | Fixed-size cells at a shaped rate. |
| `pq` | Post-quantum key agreement. |
| `seccomp`, `attest` | The filter for disk writes, and signed build manifests. |
