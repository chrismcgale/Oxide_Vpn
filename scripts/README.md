# Tests, benchmark and figures

Oxide has two levels of test. Neither level is a security audit.

- **Unit and loopback tests** (`cargo test --workspace`) need no root. They run the engine, the
  control plane and the reconnect loop in one process.
- **Live tests** start the real daemons in Linux network namespaces, with real TUN devices, routes
  and nftables rules. The scripts in this folder need root, and CI runs them.

## Live scripts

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
| `netns-path-test.sh` | A firewall drops TCP and the client still chooses the nearer server. The default MTU fits a path of 1460 with no fragments. An idle tunnel stays up. A stopped server is left. Approximately 9 minutes. |

Run one script at a time, because the scripts share namespace names:

```bash
cargo build
sudo OXIDE_SKIP_BUILD=1 bash scripts/netns-classic-test.sh
```

`resolvectl-check.sh` checks the `systemd-resolved` commands on a dummy interface. CI does not run
it. The header of the script gives the procedure.

## Coverage limits

Multihop, mesh, post-quantum, DAITA and each stealth transport have loopback tests with real
handshakes. The decoy and the seccomp filter have tests of their own. Of these features, only
post-quantum and `mimic` also have a live test.

CI also runs live tests in the crates `client-core`, `agentd` and `net-linux`, and a control-plane
test on Postgres. [ci.yml](../.github/workflows/ci.yml) gives the commands. The
[threat model](../THREAT_MODEL.md) names the test behind each protection.

## Benchmark

```bash
sudo bash scripts/netns-bench.sh
```

The script header gives the method and the options. The [reference](../docs/reference.md) has the
results and their conditions.

`netns-wan-bench.sh` measures one TCP stream across a simulated long path, with no root. Its header
gives the command and the options.

## README figures

```bash
scripts/figures/make.sh        # measure again, then draw (approximately 6 minutes)
scripts/figures/make.sh draw   # draw from the data in docs/figures/data
```

The measurements need no root: they run in a private user namespace. They need Python 3 with
matplotlib and Pillow, `ffmpeg`, `tcpdump`, `tmux` and `nft`.
