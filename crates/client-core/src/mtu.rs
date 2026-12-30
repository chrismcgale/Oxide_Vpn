//! The tunnel MTU of a client, when the configuration gives none.
//!
//! The link of the client is not enough: a network further on can have a smaller MTU, for example
//! 1460 behind a home router with 1500. So the client asks the server which sizes arrive. It
//! sends probes (see [`oxide_wg_core::probe`]) through the transport of the tunnel, each as long
//! as a full data packet of one tunnel MTU, with "don't fragment".

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tracing::{debug, warn};

use oxide_common::{InterfaceConfig, PublicKey, TransportKind};
use oxide_wg_core::{probe, PeerParams, Transport};

/// Bytes that WireGuard adds to a packet of the tunnel.
const WG_DATA_OVERHEAD: usize = 32;

/// The tunnel MTU if no server answered. It fits a path of 1460 for IPv4 and IPv6.
const UNCONFIRMED_MTU: u32 = 1380;

/// The sizes that the client tries, the largest first.
const SIZES: [u32; 8] = [1420, 1400, 1380, 1360, 1340, 1300, 1280, 1220];

/// How long the client waits for answers, and when it sends the probes a second time.
const PROBE_TIME: Duration = Duration::from_millis(1000);
const PROBE_AGAIN: Duration = Duration::from_millis(400);

/// The tunnel MTU to use, or `None` to keep that of the configuration.
pub(crate) async fn choose(iface: &InterfaceConfig, peers: &[PeerParams]) -> Option<u32> {
    if iface.mtu.is_some() {
        return None;
    }
    // A mesh has many paths, so there is nothing to measure for all of them.
    let single = match peers {
        [peer] => peer.endpoint.map(|endpoint| (peer.public_key, endpoint)),
        _ => None,
    };
    let Some((server_key, server)) = single else {
        return Some(UNCONFIRMED_MTU);
    };
    let link = oxide_net::path_mtu(server).ok();
    let upper = link.map_or(InterfaceConfig::DEFAULT_MTU, |link| {
        InterfaceConfig::mtu_for_link(link, !is_ipv4(server))
    });
    // `mimic` is a TCP stream, and DAITA has cells of one size. Neither can be probed.
    let kind = iface.transport_kind();
    if kind == TransportKind::Mimic || iface.daita {
        return Some(upper.min(iface.mtu()));
    }
    let key = iface.obfuscation_key.as_ref().map(|k| *k.as_bytes());
    match measure(kind, key, server_key, server, upper).await {
        Ok(Some(mtu)) => Some(mtu),
        Ok(None) => {
            debug!("the server answers no probe; using a safe tunnel MTU");
            Some(upper.min(UNCONFIRMED_MTU))
        }
        Err(e) => {
            warn!(error = %e, "could not measure the path; using a safe tunnel MTU");
            Some(upper.min(UNCONFIRMED_MTU))
        }
    }
}

fn is_ipv4(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv4()
}

/// The largest tunnel MTU, up to `upper`, whose full packet reaches the server and comes back.
async fn measure(
    kind: TransportKind,
    key: Option<[u8; 32]>,
    server_key: PublicKey,
    server: SocketAddr,
    upper: u32,
) -> std::io::Result<Option<u32>> {
    let socket = oxide_net::bind_dual_stack(0)?;
    oxide_net::dont_fragment(&socket)?;
    let socket = UdpSocket::from_std(socket)?;
    let transport = match (kind, key) {
        (TransportKind::Obfs, Some(key)) => Transport::obfuscated(socket, key),
        (TransportKind::Quic, Some(key)) => Transport::quic_mimic(socket, key),
        _ => Transport::plain(socket),
    };
    let mut sizes = vec![upper];
    sizes.extend(SIZES.iter().copied().filter(|&s| s < upper));
    let ids: BTreeMap<u32, u32> = sizes
        .iter()
        .copied()
        .zip(1..)
        .map(|(s, i)| (i, s))
        .collect();

    let start = tokio::time::Instant::now();
    let mut best: Option<u32> = None;
    let mut buf = [0u8; 2048];
    // `quic` puts a long header on its first packet, so let that be a small one.
    let _ = transport
        .send_to(&probe::probe(&server_key, 0, 0), server)
        .await;
    for round_end in [start + PROBE_AGAIN, start + PROBE_TIME] {
        for (&id, &size) in &ids {
            let datagram = probe::probe(&server_key, id, size as usize + WG_DATA_OVERHEAD);
            // Too large for our own link: that size does not fit.
            let _ = transport.send_to(&datagram, server).await;
        }
        while best != Some(upper) {
            let received = tokio::time::timeout_at(round_end, transport.recv_from(&mut buf)).await;
            let Ok(received) = received else {
                break;
            };
            // An ICMP error arrives here too. Only the time ends the wait.
            let Ok((n, from)) = received else {
                continue;
            };
            if from.ip().to_canonical() != server.ip().to_canonical() {
                continue;
            }
            let size = probe::answered(&buf[..n]).and_then(|id| ids.get(&id));
            // An answer of another length is not from a probe of this size.
            if let Some(&size) = size.filter(|&&s| n == s as usize + WG_DATA_OVERHEAD) {
                best = best.max(Some(size));
            }
        }
        if best == Some(upper) {
            break;
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxide_common::keys::{generate_secret, public_from_secret};
    use oxide_wg_core::testutil::MockTun;
    use oxide_wg_core::Engine;

    /// A server, and a relay in front of it that drops each datagram above `limit` bytes, like a
    /// link with a smaller MTU.
    async fn server_behind(limit: usize) -> (PublicKey, SocketAddr) {
        let key = generate_secret();
        let public = public_from_secret(&key);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = udp.local_addr().unwrap();
        let (tun, _inject, _capture) = MockTun::pair();
        let engine = Engine::build_server(&key, Vec::new(), Transport::plain(udp), tun, 100);
        tokio::spawn(engine.run());

        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let mut client = None;
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = relay.recv_from(&mut buf).await {
                let to = if from == server {
                    client
                } else {
                    client = Some(from);
                    Some(server)
                };
                if let Some(to) = to.filter(|_| n <= limit) {
                    let _ = relay.send_to(&buf[..n], to).await;
                }
            }
        });
        (public, front)
    }

    #[tokio::test]
    async fn the_mtu_is_the_largest_that_the_path_carries() {
        // UDP payload of a 1460 and a 1500 path, and of an unusual one.
        for (limit, expected) in [(1472, 1420), (1432, 1400), (1350, 1300)] {
            let (key, server) = server_behind(limit).await;
            let got = measure(TransportKind::Plain, None, key, server, 1420)
                .await
                .unwrap();
            assert_eq!(got, Some(expected), "path for {limit} bytes of UDP payload");
        }
    }

    #[tokio::test]
    async fn a_silent_server_gives_no_measurement() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let key = public_from_secret(&generate_secret());
        let got = measure(
            TransportKind::Plain,
            None,
            key,
            silent.local_addr().unwrap(),
            1420,
        )
        .await
        .unwrap();
        assert_eq!(got, None);
    }
}
