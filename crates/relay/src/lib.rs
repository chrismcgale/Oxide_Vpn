//! UDP relay for multihop entry servers.
//!
//! In Oxide (like Mullvad), multihop is not onion encryption — the client runs a single
//! WireGuard tunnel to the **exit** server's key but sends the ciphertext to the
//! **entry** server, which blindly forwards it to the exit. The entry sees the client's
//! address but only WireGuard ciphertext it can't decrypt; the exit sees the destination
//! but the traffic appears to originate from the entry. So neither server alone sees both ends.
//! Two servers that work together can, and so can the control plane: it knows the account, the
//! entry and the exit. The relay is UDP only, so it cannot carry the `mimic` (TCP) transport.
//!
//! This relay is that forwarder. It listens on a port dedicated to one exit and, for
//! each distinct client source address, opens a private upstream socket to the exit
//! (a UDP-NAT flow). Replies from the exit are sent back to the client **through the
//! listen socket**, so from the client's point of view the peer endpoint is always
//! `entry:listen_port` — exactly what its WireGuard session expects.
//!
//! Pure tokio UDP: no root, no privileges, unit-testable over loopback.

mod flows;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{ToSocketAddrs, UdpSocket};

pub use flows::Flows;

/// Room for the largest datagram of each transport (`OBFS_BUF` in `wg-core`).
const BUF: usize = 4096;
/// Drop a client flow after this much inactivity.
const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Maximum number of clients of one relay. Each one uses a file descriptor.
const MAX_FLOWS: usize = 4096;
/// How often to sweep idle flows.
const REAP_INTERVAL: Duration = Duration::from_secs(30);

/// A relay forwarding one entry port to one exit endpoint.
pub struct Relay {
    listen: Arc<UdpSocket>,
    flows: Flows,
}

impl Relay {
    /// Bind the listen socket. Use `local_addr` afterward to learn the port when binding
    /// to `:0`.
    pub async fn bind(listen_addr: impl ToSocketAddrs, exit: SocketAddr) -> io::Result<Self> {
        Ok(Self::new(UdpSocket::bind(listen_addr).await?, exit))
    }

    /// Relay on a socket that is already bound, for example a dual-stack one.
    pub fn new(listen: UdpSocket, exit: SocketAddr) -> Self {
        let listen = Arc::new(listen);
        Relay {
            flows: Flows::new(listen.clone(), exit, MAX_FLOWS, IDLE_TIMEOUT),
            listen,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listen.local_addr()
    }

    /// Run the relay forever, forwarding client<->exit datagrams. A drop of the future closes
    /// all sockets.
    pub async fn run(self) -> io::Result<()> {
        let mut buf = [0u8; BUF];
        let mut reap = tokio::time::interval(REAP_INTERVAL);
        loop {
            tokio::select! {
                r = self.listen.recv_from(&mut buf) => {
                    let (n, client) = r?;
                    self.flows.forward(&buf[..n], client).await;
                }
                _ = reap.tick() => self.flows.reap().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Client -> relay -> exit and back; the client must see replies from the relay.
    #[tokio::test]
    async fn relay_forwards_both_ways() {
        // Exit: a UDP echo server.
        let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; BUF];
            loop {
                let (n, src) = exit.recv_from(&mut b).await.unwrap();
                let _ = exit.send_to(&b[..n], src).await;
            }
        });

        let relay = Relay::bind("127.0.0.1:0", exit_addr).await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        tokio::spawn(relay.run());

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"ping-through-relay", relay_addr)
            .await
            .unwrap();

        let mut b = [0u8; BUF];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut b))
            .await
            .expect("relay round-trip timed out")
            .unwrap();
        assert_eq!(&b[..n], b"ping-through-relay");
        // Crucial: the reply appears to come from the relay, not the exit.
        assert_eq!(from, relay_addr);
    }

    #[tokio::test]
    async fn two_clients_are_isolated() {
        // Exit echoes back the source port it saw, so we can tell flows apart.
        let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; BUF];
            loop {
                let (_n, src) = exit.recv_from(&mut b).await.unwrap();
                let msg = format!("seen:{}", src.port());
                let _ = exit.send_to(msg.as_bytes(), src).await;
            }
        });

        let relay = Relay::bind("127.0.0.1:0", exit_addr).await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        tokio::spawn(relay.run());

        let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c1.send_to(b"a", relay_addr).await.unwrap();
        c2.send_to(b"b", relay_addr).await.unwrap();

        let mut b = [0u8; BUF];
        let (n1, f1) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        let seen1 = String::from_utf8_lossy(&b[..n1]).into_owned();
        let (n2, f2) = tokio::time::timeout(Duration::from_secs(2), c2.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        let seen2 = String::from_utf8_lossy(&b[..n2]).into_owned();

        // Both replies come from the relay, and each client's flow used a distinct
        // upstream source port (so the exit could tell them apart).
        assert_eq!(f1, relay_addr);
        assert_eq!(f2, relay_addr);
        assert_ne!(seen1, seen2);
    }

    /// Datagrams with false source addresses must not use all the file descriptors, and must not
    /// stop the clients that have a session.
    #[tokio::test]
    async fn a_flood_of_new_sources_has_a_limit_and_does_not_stop_a_client() {
        // The exit answers only a "handshake", as WireGuard does.
        let exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; BUF];
            loop {
                let (n, src) = exit.recv_from(&mut b).await.unwrap();
                if &b[..n] == b"handshake" {
                    let _ = exit.send_to(b"answer", src).await;
                }
            }
        });
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let flows = Flows::new(listen, exit_addr, 10, IDLE_TIMEOUT);
        let connect = |client: &'static UdpSocket| {
            let flows = &flows;
            async move {
                flows
                    .forward(b"handshake", client.local_addr().unwrap())
                    .await;
                let mut b = [0u8; BUF];
                tokio::time::timeout(Duration::from_millis(500), client.recv(&mut b))
                    .await
                    .is_ok()
            }
        };
        let mut clients = Vec::new();
        for _ in 0..2 {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            clients.push(&*Box::leak(Box::new(socket)));
        }

        assert!(connect(clients[0]).await);
        for i in 0..1000u32 {
            let fake = SocketAddr::from((std::net::Ipv4Addr::from(0x7f01_0000 + i), 9));
            flows.forward(b"junk", fake).await;
        }
        assert_eq!(flows.len().await, 10);
        let first = clients[0].local_addr().unwrap();
        assert!(flows.contains(&first).await, "the flood removed a client");

        // After a second, the flows with no answer make room for a new client.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(connect(clients[1]).await, "a new client has no service");
        assert!(flows.contains(&first).await);
    }
}
