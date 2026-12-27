//! The real host operations: routes, kill switch and teardown, in a private network namespace.
//!
//! These tests change the network configuration of the namespace that they run in, so they are
//! `ignored` by default. Run them in a new namespace. No root is necessary if the system permits
//! unprivileged user namespaces:
//!
//! ```text
//! unshare -Urn cargo test -p oxide-client-core --test live -- --ignored --test-threads=1
//! ```
#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::process::Command;
use std::time::Duration;

use oxide_client_core::{release_kill_switch, run_tunnel, ReconnectPolicy, TunnelOutcome};
use oxide_common::killswitch::PermittedEndpoint;
use oxide_common::{keys, Config};
use oxide_net::killswitch;
use oxide_wg_core::PeerParams;

const CONTROL_PLANE: &str = "198.51.100.1:8080";

/// Run a command. Returns its output, or the error text if it fails.
fn sh(cmd: &str) -> Result<String, String> {
    let out = Command::new("sh").args(["-ec", cmd]).output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// A dual-stack underlay with a default route for each family. No host answers on it.
fn underlay() {
    // Another interface means that this is not a private namespace. Do not touch it.
    let links = sh("ip -o link show").unwrap();
    for link in links.lines() {
        let name = link.split([':', '@']).nth(1).unwrap().trim();
        assert!(
            ["lo", "veth0", "veth1"].contains(&name),
            "found {name}: run this test in a new network namespace (see the top of the file)"
        );
    }
    let _ = sh("ip link del veth0");
    sh("ip link set lo up
        ip link add veth0 type veth peer name veth1
        ip addr add 10.50.0.2/24 dev veth0
        ip addr add fd00:50::2/64 dev veth0 nodad
        ip link set veth0 up
        ip link set veth1 up
        ip route add default via 10.50.0.1
        ip -6 route add default via fd00:50::1")
    .unwrap();
}

/// All routes, without the link-local ones that the kernel adds when it wants.
fn routes() -> String {
    let all = sh("ip route; ip -6 route").unwrap();
    all.lines()
        .filter(|l| !l.starts_with("fe80"))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// A full-tunnel IPv4 client config, as the control plane gives it.
fn config(transport: &str, endpoint: &str) -> (Config, Vec<PeerParams>) {
    let cfg = Config::from_toml_str(&format!(
        "[interface]
         private_key = \"{}\"
         address = \"10.8.0.2/24\"
         transport = \"{transport}\"
         obfuscation_key = \"{}\"
         [[peer]]
         public_key = \"{}\"
         endpoint = \"{endpoint}\"
         allowed_ips = [\"0.0.0.0/0\"]",
        keys::generate_secret().to_base64(),
        keys::generate_secret().to_base64(),
        keys::public_from_secret(&keys::generate_secret()).to_base64(),
    ))
    .unwrap();
    let peers = cfg.peers.iter().map(PeerParams::from_config).collect();
    (cfg, peers)
}

#[tokio::test]
#[ignore = "changes routes; run in a private network namespace"]
async fn a_failed_setup_restores_the_routes_and_keeps_the_kill_switch() {
    underlay();
    let before = routes();
    let control_plane: SocketAddr = CONTROL_PLANE.parse().unwrap();

    // Nothing answers at the endpoint, so the TCP connect of `mimic` fails after the routes and
    // the kill switch are set.
    let policy = ReconnectPolicy {
        connect_timeout: Duration::from_millis(500),
        ..Default::default()
    };
    let (cfg, peers) = config("mimic", "10.50.0.3:443");
    let outcome = run_tunnel(
        &cfg.interface,
        peers,
        Some(&[control_plane]),
        Some(policy),
        std::future::pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(outcome, TunnelOutcome::LinkDead { was_up: false });
    assert_eq!(routes(), before);

    let rules = sh("nft list table inet oxide-ks").unwrap();
    for expected in [
        "policy drop",
        "ip daddr 10.50.0.3 tcp dport 443 accept",
        "ip daddr 198.51.100.1 tcp dport 8080 accept",
    ] {
        assert!(rules.contains(expected), "no `{expected}` in:\n{rules}");
    }

    release_kill_switch().await.unwrap();
    assert!(sh("nft list table inet oxide-ks").is_err());
}

#[tokio::test]
#[ignore = "changes routes; run in a private network namespace"]
async fn ipv6_is_unreachable_during_an_ipv4_only_tunnel() {
    underlay();
    let before = routes();
    let (cfg, peers) = config("plain", "10.50.0.3:51820");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let outcome = run_tunnel(
        &cfg.interface,
        peers,
        None,
        None,
        async {
            let _ = stopped.await;
        },
        move |_| {
            let v4 = sh("ip route get 192.0.2.1").unwrap();
            assert!(v4.contains("dev oxide0"), "{v4}");
            for dst in ["2001:db8::1", "fd12::1"] {
                let route = sh(&format!("ip -6 route get {dst}"));
                assert!(
                    route.is_err(),
                    "{dst} has a route around the tunnel: {route:?}"
                );
            }
            stop.send(()).unwrap();
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, TunnelOutcome::Disconnected);
    assert_eq!(routes(), before);
}

#[tokio::test]
#[ignore = "installs firewall rules; run in a private network namespace"]
async fn kill_switch_replaces_its_rules_and_drops_the_rest() {
    underlay();
    let old: SocketAddr = "10.50.0.3:51820".parse().unwrap();
    let new: SocketAddr = "10.50.0.4:51820".parse().unwrap();
    let v6: SocketAddr = "[fd00:50::3]:51820".parse().unwrap();
    let send = |to: SocketAddr| {
        let any = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        UdpSocket::bind(any).unwrap().send_to(b"x", to)
    };
    let blocked = |to| send(to).is_err_and(|e| e.kind() == ErrorKind::PermissionDenied);

    killswitch::enable("oxide0", &[PermittedEndpoint::udp(old)]).unwrap();
    assert!(send(old).is_ok());
    assert!(blocked(new) && blocked(v6));

    // The second call replaces the rules of the first.
    killswitch::enable("oxide0", &[PermittedEndpoint::udp(new)]).unwrap();
    assert!(send(new).is_ok());
    assert!(blocked(old) && blocked(v6));
    let rules = sh("nft list table inet oxide-ks").unwrap();
    assert!(
        rules.contains("ip daddr 10.50.0.4 udp dport 51820 accept"),
        "the protocol is not part of the permit:\n{rules}"
    );

    // An IPv6 endpoint also needs neighbour discovery.
    killswitch::enable("oxide0", &[PermittedEndpoint::udp(v6)]).unwrap();
    assert!(send(v6).is_ok());
    let rules = sh("nft list table inet oxide-ks").unwrap();
    assert!(rules.contains("nd-neighbor-solicit accept"), "{rules}");

    release_kill_switch().await.unwrap();
    release_kill_switch().await.unwrap(); // idempotent
    assert!(send(old).is_ok());
}
