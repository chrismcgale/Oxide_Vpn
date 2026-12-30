# Threat model

This file says what Oxide protects, from whom, and what it does not protect. Oxide has no
independent security audit. Please review it before you apply it to safety-critical systems.

## Assets

1. The content of the traffic between the client and the exit server.
2. The connection between a person (real IP address, account) and the destinations that they use.
3. The fact that a person uses a VPN. The protection for this one is weak.
4. The secrets: device keys, server keys, the post-quantum seed, obfuscation keys, tokens.

## What each party can see

"Yes" means that the party sees it in normal operation, with no attack.

| Party | Real address of the client | Account | Destinations and plaintext after the exit | Device key |
|-------|:---:|:---:|:---:|:---:|
| Local network or ISP | yes | no, if TLS protects the control plane | no | no |
| Server, single-hop | yes | no | yes | yes |
| Entry relay, multihop | yes | no | no | no |
| Exit server, multihop | no, it sees the entry | no | yes | yes |
| Control plane | yes, for each request | yes | no | yes |
| Destination | no, it sees the exit | no | its own traffic | no |

The control plane also knows the server of each device, and the entry and exit of a multihop
request. It does not store the pair with the device, but it stores that the relay route exists.
An application can protect its plaintext after the exit with TLS or a similar protocol.

## Adversaries, and what stops them

| Adversary | Protection | Evidence |
|-----------|------------|----------|
| Reads the traffic on the path | WireGuard (boringtun) from the client to the exit. | Loopback tests, `netns-interop-test.sh` |
| Waits for the tunnel to fail | The kill switch drops all output and all forwarded traffic that is not permitted. It stays across a reconnect, an error and a crash. | `supervise_tests.rs`, `tests/live.rs`, `netns-leak-test.sh` |
| Uses IPv6 to see traffic around an IPv4 tunnel | The IPv6 default route is unreachable. The kill switch covers both families. | `tests/live.rs`, `netns-leak-test.sh` |
| Reads DNS queries on the local network | A full tunnel uses a resolver inside the tunnel, with its own host route. Without one, the client does not connect. `--keep-system-dns` removes this protection. | `tests/live.rs`, `netns-leak-test.sh` |
| Injects routes through DHCP | The kill switch drops traffic that leaves by the wrong interface. **Without the kill switch there is no protection.** | The drop policy is tested. This attack is not. |
| Records traffic now and has a quantum computer later | An ML-KEM-768 secret in the WireGuard preshared key, if the server has a key. | `pq_flow.rs`, `netns-rekey-test.sh` |
| Controls one multihop server | The entry has no plaintext. The exit has no client address. | `multihop_flow.rs` |
| Blocks WireGuard by its header or packet sizes | `obfs`, `quic` or `mimic` changes the outer format. | Codec and loopback tests. No test against a real filter. |
| Sends probes to find servers | `quic` gives no answer without a valid token, or the answer of a decoy. A server answers a path probe only if the sender has its public key (and, with a stealth transport, the shared key). **Every account holder has both**, so an account holder can confirm that an address is an Oxide server. The answer is never larger than the probe, makes no state and moves no endpoint. | Transport and decoy tests, `probe.rs`, `tunnel.rs` |
| Uses an account to reach the networks behind the server, its services, or other clients | The nftables rules of `[nat]` drop private, link-local and multicast destinations, new connections to the server itself (not ICMP and DNS), and traffic between clients. `[nat] allow` and `client_to_client` open them. A server with no `[nat]` section has no such rules. | `net-linux/tests/live.rs` |
| Controls the agent as another local user | The socket has mode 0660 for the group `oxide`, or 0600 without that group. The agent also checks the credentials of each connection. | `oxide-agentd/src/access.rs` |
| Reads secret files as another local user | The files that Oxide writes have mode 0600 from the moment that they are opened. For a file that a person made (`server.toml`, `client.toml`, `admin.toml`), there is only a warning if other users can read it. | `secret_file.rs`, `provision_mode.rs` |

## What Oxide does not protect against

- **An observer of both ends.** A party that sees the traffic into the entry and out of the exit
  can compare time and volume. DAITA changes the pattern between the client and the server, but
  no test measures it against a classifier.
- **An entry and an exit that work together.** Together they know the address and the destinations.
- **A malicious control plane.** It gives the server keys to the client, so it can send a client to
  its own server. It can also remove the post-quantum key, and the client does not warn.
- **A control plane without TLS.** The service itself is plain HTTP. An observer then gets the
  account number, and a person on the path can change the server keys. Use a TLS proxy.
- **A malicious or seized server.** The running exit has the plaintext, the peer addresses and the
  session keys in memory. The disk-write filter is a deny list with known gaps. A build manifest
  does not prove what a server runs.
- **A stolen post-quantum seed.** The server key is static. The seed and the stored ciphertexts
  give all preshared keys, also after a rotation. X25519 still protects the session.
- **A censor with an account.** Any person can make an account and get the server list and the
  shared obfuscation keys.
- **A parser for QUIC or TLS.** `quic` and `mimic` use some of the outer format of these protocols.
  They are not valid sessions, and a careful observer can tell.
- **Traffic during a reconnect without the kill switch.** It uses the normal route.
- **Identification above the network.** Browser fingerprints, cookies and logins still work.
- **A compromised client device**, a local process with root, or a member of the group `oxide`. Every local process can also send
  packets to the permitted server and control-plane ports.
- **Secrets in arguments.** `manifest --key` and `--admin-token` are visible to other local users
  in `/proc`. `OXIDE_ADMIN_TOKEN` avoids this for the token.
- **Denial of service.** The server limits handshakes, relay clients, probes and `mimic`
  connections. A datagram that is not authentic cannot move the endpoint of a client. The control
  plane limits requests, new accounts and new devices by address, and the devices of each account.
  These limits only slow a person down. With the default of 64 new devices each day, one address
  can use all the tunnel addresses of a `/24` server in 4 days, and keep them. Many addresses do it
  immediately. There is no other protection.

## The kill switch and a disconnect

The switch is active from before the first request to the control plane until the user disconnects.
It permits loopback, the tunnel interface, the current server, and the control plane. An IPv6
endpoint also needs neighbour discovery. Traffic that the host routes for containers, virtual
machines or a hotspot can use only the tunnel interface. From the tunnel, only replies can enter
these networks. A guest on a layer 2 bridge with a physical interface is not covered: it has its
own connection to the local network, and its packets do not go through these rules.

- **A deliberate disconnect opens it.** Ctrl-C, SIGTERM, a disconnect in the TUI, or a stop of
  `oxide-agentd` restores the routes and DNS, and normal traffic starts again.
- **Nothing else opens it.** After a crash the host, and all networks behind it, have no
  connection until `sudo oxide-client unblock`.
- **Before it starts**, one DNS lookup finds the control plane. That lookup is visible to the local
  network. The session then uses the same addresses.

## What is stored

| Where | Data | Protection |
|-------|------|------------|
| Control plane: accounts | Account number, creation time | Clear text in the database. SQLite mode 0600. |
| Control plane: devices | Account number, public key, current server, tunnel address, post-quantum ciphertext, creation time, day of last use | Same. A move to another server replaces the row. The row goes away after 30 days with no use, after a "new identity", or with `oxide-client remove-devices`. |
| Control plane: mesh | Account number, public key, mesh address, **real endpoint**, creation time, day of last use | Same. It goes away after 30 days with no use. |
| Control plane: servers | Keys and endpoints, tokens, obfuscation keys, byte totals | Same |
| Control plane: memory | Source addresses, for the rate limits | Not on disk. An entry goes away with the first request after its time window (one minute, one hour for a new account, or one day for a new device). |
| Server | Peers and endpoints | Memory only. The config file has the server's secrets, mode 0600. |
| Server log | At the default level, an entry relay writes the client address if it cannot forward a packet. At `debug`, peer keys and addresses. | Standard output. The host can store it. |
| Client | Device key | File, mode 0600 |
