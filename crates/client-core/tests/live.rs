//! The real host operations: routes, kill switch and teardown, in a private network namespace.
//!
//! These tests change the network configuration of the namespace that they run in, and one of them
//! mounts over `/etc`. So they are `ignored` by default. Run them in new namespaces. No root is necessary if the system permits
//! unprivileged user namespaces:
//!
//! ```text
//! unshare -Urnm cargo test -p oxide-client-core --test live -- --ignored --test-threads=1
//! ```
#![cfg(target_os = "linux")]

#[path = "common/private_dns.rs"]
mod private_dns;

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::process::Command;
use std::time::Duration;

use oxide_client_core::{
    recover_from_crash, release_kill_switch, run_supervised, run_tunnel, ConnectRequest,
    ReconnectPolicy, TunnelOutcome,
};
use oxide_common::killswitch::PermittedEndpoint;
use oxide_common::{keys, Config};
use oxide_control_client::ControlClient;
use oxide_control_plane::{add_server, db, serve, AppState, NewServer};
use oxide_net::{killswitch, TunDevice};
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
            ["lo", "veth0", "veth1", "guest0"].contains(&name),
            "found {name}: run this test in a new network namespace (see the top of the file)"
        );
    }
    let _ = sh("ip link del veth0");
    let _ = sh("ip link del guest0");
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
         keep_system_dns = true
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

/// A different network namespace.
struct Namespace(std::process::Child);

impl Namespace {
    fn new() -> Self {
        let child = Command::new("unshare").args(["-n", "sleep", "120"]).spawn();
        let namespace = Namespace(child.unwrap());
        // `unshare` needs a moment to enter the new namespace.
        let own = std::fs::read_link("/proc/self/ns/net").unwrap();
        let theirs = format!("/proc/{}/ns/net", namespace.pid());
        while std::fs::read_link(&theirs).unwrap() == own {
            std::thread::sleep(Duration::from_millis(10));
        }
        namespace
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Run a command in the namespace. Returns its output.
    fn sh(&self, cmd: &str) -> String {
        let pid = self.pid().to_string();
        let out = Command::new("nsenter")
            .args(["-t", &pid, "-n", "sh", "-ec", cmd])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    /// Send 50 datagrams to an address.
    fn send(&self, to: &str) {
        self.sh(&format!(
            "python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(50): s.sendto(b\"x\", (\"{to}\", 9))'"
        ));
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The number of packets in the output of `ip -s -j link show`. `direction` is `rx` or `tx`.
fn packets(link: &str, direction: &str) -> u64 {
    let counters = link.split(&format!("\"{direction}\":")).nth(1).unwrap();
    let count = counters.split("\"packets\":").nth(1).unwrap();
    let digits: String = count.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

/// A network namespace behind the host, like a container: 10.60.0.2 on `guest0`.
struct Guest(Namespace);

impl Guest {
    fn new() -> Self {
        let guest = Guest(Namespace::new());
        sh(&format!(
            "ip link add guest0 type veth peer name eth0 netns {}
            ip addr add 10.60.0.1/24 dev guest0
            ip link set guest0 up
            sysctl -qw net.ipv4.ip_forward=1
            ip neigh replace 10.50.0.1 lladdr 02:00:00:00:00:01 dev veth0",
            guest.0.pid()
        ))
        .unwrap();
        guest.0.sh("ip addr add 10.60.0.2/24 dev eth0
            ip link set eth0 up
            ip route add default via 10.60.0.1");
        guest
    }

    /// Send 50 datagrams to the internet. Returns how many left the host on `veth0`.
    fn send_out(&self) -> u64 {
        let sent = || packets(&sh("ip -s -j link show veth0").unwrap(), "tx");
        let before = sent();
        self.0.send("192.0.2.1");
        sent() - before
    }
}

#[tokio::test]
#[ignore = "installs firewall rules; run in a private network namespace"]
async fn kill_switch_blocks_traffic_that_the_host_forwards() {
    underlay();
    let guest = Guest::new();
    assert!(guest.send_out() >= 50, "the test cannot see a leak");

    let server: SocketAddr = "10.50.0.3:51820".parse().unwrap();
    killswitch::enable("oxide0", &[PermittedEndpoint::udp(server)]).unwrap();
    // The kernel can send some packets of its own, for example IPv6 router solicitations.
    let leaked = guest.send_out();
    assert!(leaked < 10, "{leaked} packets of the guest left the host");

    release_kill_switch().await.unwrap();
    assert!(guest.send_out() >= 50);
}

/// The VPN server is at the other end of `oxide0`. It can answer a guest of the host, but it cannot
/// start a connection to one.
#[tokio::test]
#[ignore = "installs firewall rules; run in a private network namespace"]
async fn kill_switch_lets_only_replies_into_the_host_networks() {
    underlay();
    let (guest, vpn_server) = (Guest::new(), Namespace::new());
    sh(&format!(
        "ip link add oxide0 type veth peer name eth0 netns {}
        ip addr add 10.8.0.2/24 dev oxide0
        ip link set oxide0 up",
        vpn_server.pid()
    ))
    .unwrap();
    vpn_server.sh("ip addr add 10.8.0.1/24 dev eth0
        ip link set eth0 up
        ip route add default via 10.8.0.2");
    let received = || packets(&guest.0.sh("ip -s -j link show eth0"), "rx");
    let send_in = || {
        let before = received();
        vpn_server.send("10.60.0.2");
        received() - before
    };
    assert!(send_in() >= 50, "the test cannot see the packets");

    let server: SocketAddr = "10.50.0.3:51820".parse().unwrap();
    killswitch::enable("oxide0", &[PermittedEndpoint::udp(server)]).unwrap();
    // The guest has no program on the port, so conntrack never saw an answer: the flow is new.
    let entered = send_in();
    assert!(entered < 10, "{entered} packets of the server entered");
    guest.0.sh("ping -c 1 -W 2 10.8.0.1");

    release_kill_switch().await.unwrap();
    sh("ip link del oxide0").unwrap();
}

/// Start a tunnel and drop it with no teardown, like `kill -9`.
async fn connect_and_crash() {
    let (cfg, peers) = config("plain", "10.50.0.3:51820");
    let (up, ready) = tokio::sync::oneshot::channel::<()>();
    let tunnel = run_tunnel(
        &cfg.interface,
        peers,
        None,
        None,
        std::future::pending(),
        move |_| up.send(()).unwrap(),
    );
    tokio::select! {
        r = tunnel => panic!("the tunnel did not start: {r:?}"),
        _ = ready => {}
    }
}

/// Wait for a condition: the interface disappears only when the last engine task ends.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no result in 10 s: {what}");
}

/// After `kill -9`, the route to the server and the IPv6 block stay. They must not stop the next
/// connection, and `unblock` must remove them.
#[tokio::test]
#[ignore = "changes routes; run in a private network namespace"]
async fn a_crash_does_not_stop_the_next_connection() {
    underlay();
    let before = routes();
    connect_and_crash().await;
    assert!(routes().contains("10.50.0.3 via 10.50.0.1"), "{}", routes());
    connect_and_crash().await;
    release_kill_switch().await.unwrap();
    eventually("the first routes", || routes() == before).await;
}

/// The next tunnel must know that the old routes are its own: it removes them at the end, and it
/// does not use an old gateway.
#[tokio::test]
#[ignore = "changes routes; run in a private network namespace"]
async fn the_next_tunnel_removes_the_routes_of_a_crashed_one() {
    underlay();
    connect_and_crash().await;
    sh("ip route replace default via 10.50.0.9").unwrap(); // the host moved to a new gateway
    let (cfg, peers) = config("plain", "10.50.0.3:51820");
    let (up, mut ready) = tokio::sync::watch::channel(String::new());
    let mut stop = ready.clone();
    let stop = async move {
        let _ = stop.changed().await;
    };
    run_tunnel(&cfg.interface, peers, None, None, stop, move |_| {
        up.send(routes()).unwrap();
    })
    .await
    .unwrap();
    let during = ready.borrow_and_update().clone();
    assert!(during.contains("10.50.0.3 via 10.50.0.9"), "{during}");
    let after = routes();
    assert!(!after.contains("10.50.0.3 via"), "{after}");
    assert!(!after.contains("unreachable"), "{after}");
}

/// A client that stops with no cleanup leaves the address of the tunnel DNS in `resolv.conf`. The
/// next client must find a control plane that has a name.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes routes and /etc; run in private network and mount namespaces"]
async fn a_crash_does_not_stop_the_lookup_of_the_control_plane() {
    underlay();
    let dir = std::env::temp_dir().join("oxide-live-dns");
    private_dns::start(&dir);
    let pool = db::connect(&dir.join("cp.db").to_string_lossy())
        .await
        .unwrap();
    let public_key = keys::public_from_secret(&keys::generate_secret()).to_base64();
    let server = NewServer {
        id: "a",
        public_key: &public_key,
        endpoint: "10.50.0.3:51820",
        cidr: "10.8.0.0/24".parse().unwrap(),
        country: None,
        city: None,
        capacity: 0,
        dns: None,
        obfuscation_key: None,
        pq_public_key: None,
        transport: None,
        daita: false,
    };
    add_server(&pool, server).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    let url = format!("http://{}:{port}", private_dns::NAME);
    let account = ControlClient::new(&url).create_account().await.unwrap();

    let connect_and_crash = |kill_switch: bool| {
        let req = ConnectRequest {
            control_plane: url.clone(),
            control_plane_addrs: Vec::new(),
            account: account.clone(),
            server: None,
            exit: None,
            entry: None,
            country: None,
            city: None,
            key_file: dir.join("device.key"),
            mtu: None,
            keep_system_dns: false,
            exclude: Vec::new(),
            measure_delay: false,
            rekey_interval: None,
        };
        async move {
            let (_stop, stop) = tokio::sync::watch::channel(false);
            let (_identity, identity) = tokio::sync::watch::channel(0);
            let (up, mut ready) = tokio::sync::mpsc::unbounded_channel();
            let session = run_supervised(
                req,
                kill_switch,
                ReconnectPolicy::default(),
                stop,
                identity,
                move |_| up.send(()).unwrap(),
                |_| {},
            );
            tokio::select! {
                r = session => panic!("the client stopped: {r:?}"),
                _ = ready.recv() => {}
                () = tokio::time::sleep(Duration::from_secs(15)) => panic!("no tunnel"),
            }
        }
    };
    let resolv_conf = || std::fs::read_to_string(private_dns::RESOLV_CONF).unwrap();
    let original = resolv_conf();
    for kill_switch in [false, true] {
        connect_and_crash(kill_switch).await;
        assert!(resolv_conf().contains("nameserver 10.8.0.1"));
        eventually("no interface", || sh("ip link show oxide0").is_err()).await;
    }

    // The interface shows that a client operates, so its configuration must stay.
    let tun = TunDevice::create("oxide0").unwrap();
    recover_from_crash().await;
    assert!(resolv_conf().contains("nameserver 10.8.0.1"));
    drop(tun);
    recover_from_crash().await;
    assert_eq!(resolv_conf(), original);
    assert!(sh("nft list table inet oxide-ks").is_ok());

    release_kill_switch().await.unwrap();
}

#[tokio::test]
#[ignore = "changes routes; run in a private network namespace"]
async fn a_full_tunnel_without_dns_in_the_tunnel_is_refused() {
    underlay();
    let before = routes();
    // The address of the server has a route around the tunnel.
    for dns in [None, Some("10.50.0.3")] {
        let (mut cfg, peers) = config("plain", "10.50.0.3:51820");
        cfg.interface.keep_system_dns = false;
        cfg.interface.dns = dns.map(|d| d.parse().unwrap());
        let error = run_tunnel(
            &cfg.interface,
            peers,
            None,
            None,
            std::future::pending(),
            |_| panic!("started"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Set `dns`"), "{error:#}");
        assert_eq!(routes(), before);
    }
}
