//! No-root latency estimation to a VPN server.
//!
//! Two measurements run together, and the first answer counts:
//!
//!   * a probe on the UDP port of the server (see [`oxide_wg_core::probe`]). A server with the
//!     `plain` transport answers it, also behind a firewall that permits only that port;
//!   * a TCP connect to the same port. A `mimic` server accepts it, and a host that refuses it
//!     also shows its delay. This is for the stealth transports, whose key the client does not
//!     have before it registers, and for older servers. A firewall that drops TCP gives nothing.
//!
//! Either way it is an estimate for ranking servers, not a precise path RTT.

use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use oxide_common::api::ServerInfo;
use oxide_common::PublicKey;
use oxide_wg_core::probe;

/// Default probe timeout — beyond this a server is treated as unreachable for ranking.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1500);

/// Time a TCP connect to `endpoint` (`host:port`). Returns the round-trip estimate, or `None`
/// if the probe timed out or the host couldn't be resolved. A refused connection still counts:
/// the refusal itself came back over the network, so its timing is a valid RTT.
pub async fn tcp_ping(endpoint: &str, timeout: Duration) -> Option<Duration> {
    let start = tokio::time::Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(endpoint)).await {
        // Connected within the window.
        Ok(Ok(_stream)) => Some(start.elapsed()),
        // The connect resolved to an error. A refusal means the host answered (reachable);
        // a resolution failure means we never got on the network (not a latency signal).
        Ok(Err(e)) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                Some(start.elapsed())
            }
            _ => None,
        },
        // Timed out: unreachable for our purposes.
        Err(_elapsed) => None,
    }
}

/// Time a probe on the UDP port of `endpoint` (`IP:port`). `None` if no answer arrives in time.
async fn udp_ping(endpoint: &str, key: PublicKey, timeout: Duration) -> Option<Duration> {
    let server = tokio::net::lookup_host(endpoint).await.ok()?.next()?;
    let local = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).await.ok()?;
    socket.connect(server).await.ok()?;
    let start = tokio::time::Instant::now();
    let datagram = probe::probe(&key, 1, probe::MIN_PROBE_LEN);
    let answer = async {
        let mut buf = [0u8; 256];
        // One lost datagram must not decide the choice, so ask again.
        let mut again = tokio::time::interval(timeout / 3);
        loop {
            tokio::select! {
                _ = again.tick() => {
                    let _ = socket.send(&datagram).await;
                }
                n = socket.recv(&mut buf) => {
                    // An ICMP error means that nothing listens there.
                    if probe::answered(&buf[..n.ok()?]) == Some(1) {
                        return Some(start.elapsed());
                    }
                }
            }
        }
    };
    tokio::time::timeout(timeout, answer).await.ok()?
}

/// The delay to a server, from the first of the two measurements that gets an answer.
pub async fn ping(endpoint: &str, key: PublicKey, timeout: Duration) -> Option<Duration> {
    let udp = udp_ping(endpoint, key, timeout);
    let tcp = tcp_ping(endpoint, timeout);
    tokio::pin!(udp, tcp);
    tokio::select! {
        r = &mut udp => match r {
            Some(rtt) => Some(rtt),
            None => tcp.await,
        },
        r = &mut tcp => match r {
            Some(rtt) => Some(rtt),
            None => udp.await,
        },
    }
}

/// How long a choice between equal servers may wait for an answer.
pub const CHOICE_TIMEOUT: Duration = Duration::from_millis(500);

/// The index of the server that answers first, so the one with the shortest delay. `None` if no
/// server answers in time, for example because they are old and a firewall drops TCP.
pub async fn nearest(servers: &[&ServerInfo], timeout: Duration) -> Option<usize> {
    let mut probes = tokio::task::JoinSet::new();
    for (i, server) in servers.iter().enumerate() {
        let (endpoint, key) = (server.endpoint.clone(), server.public_key);
        probes.spawn(async move { ping(&endpoint, key, timeout).await.map(|_| i) });
    }
    while let Some(done) = probes.join_next().await {
        if let Ok(Some(i)) = done {
            return Some(i); // the drop of `probes` stops the others
        }
    }
    None
}

/// Format a latency measurement for a compact status column.
pub fn format_latency(rtt: Option<Duration>) -> String {
    match rtt {
        Some(d) => format!("{}ms", d.as_millis()),
        None => "—".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxide_common::keys::{generate_secret, public_from_secret};
    use oxide_wg_core::testutil::MockTun;
    use oxide_wg_core::{Engine, Transport};

    #[tokio::test]
    async fn ping_measures_a_reachable_listener() {
        // A bound-but-unaccepted listener still completes the TCP handshake, so connect succeeds.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rtt = tcp_ping(&addr.to_string(), DEFAULT_TIMEOUT).await;
        assert!(rtt.is_some(), "loopback listener should be reachable");
    }

    #[tokio::test]
    async fn ping_counts_a_refused_port_as_reachable() {
        // Bind then drop to get a port nobody is listening on: the OS replies RST (refused),
        // which is a real round-trip, so we still record a measurement.
        let addr = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let rtt = tcp_ping(&addr.to_string(), DEFAULT_TIMEOUT).await;
        assert!(rtt.is_some(), "a refused loopback port is still reachable");
    }

    fn server(endpoint: String, public_key: PublicKey) -> ServerInfo {
        ServerInfo {
            id: endpoint.clone(),
            public_key,
            endpoint,
            country: None,
            city: None,
            active_peers: 0,
            capacity: 0,
            healthy: true,
            pq_public_key: None,
        }
    }

    fn key() -> PublicKey {
        public_from_secret(&generate_secret())
    }

    #[tokio::test]
    async fn nearest_ignores_endpoints_that_do_not_answer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = server(listener.local_addr().unwrap().to_string(), key());
        // No port, so the connect fails before any packet leaves the host.
        let silent = server("not an endpoint".into(), key());
        let found = nearest(&[&silent, &near], DEFAULT_TIMEOUT).await;
        assert_eq!(found, Some(1));
        assert_eq!(nearest(&[&silent], DEFAULT_TIMEOUT).await, None);
        assert_eq!(nearest(&[], DEFAULT_TIMEOUT).await, None);
    }

    /// A firewall can drop TCP to the UDP port, so a server must answer on that port itself.
    /// `scripts/netns-path-test.sh` does the same with a real firewall rule.
    #[tokio::test]
    async fn a_server_is_measured_on_its_udp_port() {
        let secret = generate_secret();
        let public = public_from_secret(&secret);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = udp.local_addr().unwrap().to_string();
        let (tun, _inject, _capture) = MockTun::pair();
        let engine = Engine::build_server(&secret, Vec::new(), Transport::plain(udp), tun, 100);
        tokio::spawn(engine.run());

        assert!(udp_ping(&endpoint, public, DEFAULT_TIMEOUT).await.is_some());
        // Without the public key of the server there is no answer.
        let short = Duration::from_millis(300);
        assert!(udp_ping(&endpoint, key(), short).await.is_none());
    }

    #[test]
    fn format_latency_renders() {
        assert_eq!(format_latency(Some(Duration::from_millis(42))), "42ms");
        assert_eq!(format_latency(None), "—");
    }
}
