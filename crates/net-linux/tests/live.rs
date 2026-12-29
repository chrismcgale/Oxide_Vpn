//! The NAT rules of the server with real packets, in a private network namespace:
//!
//! ```text
//! unshare -Urn cargo test -p oxide-net-linux --test live -- --ignored
//! ```
#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::process::{Child, Command};
use std::time::Duration;

use oxide_net_linux::nat::{self, ClientAccess};

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").args(["-ec", cmd]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// The network namespace of the clients. Its interface is the other end of `oxide0`.
struct Clients(Child);

impl Clients {
    fn new() -> Self {
        let child = Command::new("unshare").args(["-n", "sleep", "120"]).spawn();
        let clients = Clients(child.unwrap());
        // `unshare` needs a moment to enter the new namespace.
        let own = std::fs::read_link("/proc/self/ns/net").unwrap();
        let theirs = format!("/proc/{}/ns/net", clients.0.id());
        while std::fs::read_link(&theirs).unwrap() == own {
            std::thread::sleep(Duration::from_millis(10));
        }
        clients
    }

    fn sh(&self, cmd: &str) {
        let pid = self.0.id();
        sh(&format!("nsenter -t {pid} -n sh -ec '{cmd}'"));
    }

    fn send(&self, to: &str, port: u16) {
        self.sh(&format!(
            "python3 -c \"import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(50): s.sendto(bytes(8), (\\\"{to}\\\", {port}))\""
        ));
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Drop for Clients {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sent_on(interface: &str) -> u64 {
    // The counters in `/sys` are those of the namespace that mounted it.
    let stats = sh(&format!("ip -s -j link show {interface}"));
    let tx = stats.split("\"tx\":").nth(1).unwrap();
    let packets = tx.split("\"packets\":").nth(1).unwrap();
    let digits: String = packets.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

#[test]
#[ignore = "changes routes and nftables; run in a private network namespace"]
fn a_client_gets_the_internet_and_not_the_private_networks() {
    let links = sh("ip -o link show");
    assert_eq!(links.lines().count(), 1, "not a new namespace:\n{links}");
    let clients = Clients::new();
    sh(&format!(
        "ip link set lo up
        ip link add oxide0 type veth peer name eth0 netns {}
        ip addr add 10.8.0.1/24 dev oxide0
        ip link set oxide0 up
        ip neigh add 10.8.0.3 lladdr 02:00:00:00:00:03 dev oxide0
        ip link add wan0 type dummy
        ip addr add 198.51.100.2/24 dev wan0
        ip link set wan0 up
        ip route add default via 198.51.100.1
        ip neigh add 198.51.100.1 lladdr 02:00:00:00:00:01 dev wan0
        ip link add lan0 type dummy
        ip addr add 192.168.7.1/24 dev lan0
        ip link set lan0 up
        ip neigh add 192.168.7.5 lladdr 02:00:00:00:00:05 dev lan0
        sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 \
            net.ipv4.conf.oxide0.send_redirects=0",
        clients.0.id()
    ));
    clients.sh("ip addr add 10.8.0.2/32 dev eth0
        ip link set eth0 up
        ip route add 10.8.0.1 dev eth0
        ip route add default via 10.8.0.1");

    // How many of 50 datagrams from a client leave the server on `interface`.
    let forwarded = |to: &str, interface: &str| {
        let before = sent_on(interface);
        clients.send(to, 9);
        sent_on(interface) - before
    };
    let received = |on: &str, port: u16| {
        let socket = UdpSocket::bind((on, port)).unwrap();
        socket.set_nonblocking(true).unwrap();
        clients.send(on, port);
        match socket.recv(&mut [0; 16]) {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => false,
            Err(e) => panic!("{e}"),
        }
    };
    // Some packets are from the kernel, so the counts are not exact.
    let all = |n: u64| n >= 50;
    let none = |n: u64| n < 10;

    nat::enable_masquerade("oxide0", "wan0", &ClientAccess::default()).unwrap();
    assert!(all(forwarded("203.0.113.5", "wan0")), "no internet");
    assert!(none(forwarded("192.168.7.5", "lan0")), "private network");
    assert!(none(forwarded("169.254.169.254", "wan0")), "cloud metadata");
    assert!(none(forwarded("10.8.0.3", "oxide0")), "another client");
    assert!(received("10.8.0.1", 53), "DNS of the server");
    assert!(!received("10.8.0.1", 8080), "a service of the server");
    assert!(!received("192.168.7.1", 8080));
    assert!(!received("198.51.100.2", 8080));

    let access = ClientAccess {
        allow: vec!["192.168.7.1/24".parse().unwrap()],
        client_to_client: true,
    };
    nat::enable_masquerade("oxide0", "wan0", &access).unwrap();
    assert!(all(forwarded("192.168.7.5", "lan0")));
    assert!(all(forwarded("10.8.0.3", "oxide0")));
    assert!(received("192.168.7.1", 8080));
    assert!(none(forwarded("169.254.169.254", "wan0")));
    assert!(!received("198.51.100.2", 8080));
    nat::disable_masquerade().unwrap();
}
