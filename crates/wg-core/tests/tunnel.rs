//! End-to-end tunnel test with no root and no TUN device.
//!
//! Two `Engine`s (a "server" and a "client") talk to each other over loopback UDP,
//! each backed by an in-memory `MockTun` instead of a real `/dev/net/tun`. We inject a
//! plaintext IP packet at the client's tunnel side and assert it comes out — byte for
//! byte — at the server's tunnel side. This drives the real boringtun handshake,
//! ChaCha20-Poly1305 encapsulation, and allowed-IPs routing entirely in userspace.

use std::future::pending;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::Mutex;

use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_common::TunQueue;
use oxide_wg_core::{Daita, Engine, EngineHandle, MimicTransport, PeerParams, Transport};

/// In-memory stand-in for a TUN device. `recv` yields packets the test injected
/// (as if the OS wanted to send them out); `send` captures packets the engine wrote
/// (decapsulated inbound traffic).
struct MockTun {
    inject: Mutex<UnboundedReceiver<Vec<u8>>>,
    capture: UnboundedSender<Vec<u8>>,
}

impl MockTun {
    fn pair() -> (Self, UnboundedSender<Vec<u8>>, UnboundedReceiver<Vec<u8>>) {
        let (inject_tx, inject_rx) = unbounded_channel();
        let (capture_tx, capture_rx) = unbounded_channel();
        (
            MockTun {
                inject: Mutex::new(inject_rx),
                capture: capture_tx,
            },
            inject_tx,
            capture_rx,
        )
    }
}

impl TunQueue for MockTun {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.inject.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            // Channel closed: never yield again (returning Ok(0) would busy-loop).
            None => pending().await,
        }
    }

    async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.capture.send(buf.to_vec());
        Ok(buf.len())
    }
}

/// Build a minimal 20-byte IPv4 header + payload so `Tunn::dst_address` can route it
/// and boringtun's inbound source check can read the source address.
fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut p = vec![0u8; 20 + payload.len()];
    p[0] = 0x45; // version 4, IHL 5
    p[2..4].copy_from_slice(&total_len.to_be_bytes());
    p[8] = 64; // TTL
    p[9] = 17; // protocol UDP (arbitrary; not validated here)
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..].copy_from_slice(payload);
    p
}

#[tokio::test]
async fn tunnel_carries_a_packet_end_to_end() {
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    // Loopback UDP sockets; the client dials the server's actual bound port.
    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Server: knows the client only by key + allowed_ips; endpoint is learned.
    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::plain(server_udp),
        server_tun,
    );

    // Client: dials the server, routes the tunnel subnet to it.
    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::plain(client_udp),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Inject a packet at the client's tunnel side, destined for the server tunnel IP.
    let payload = b"oxide tunnel works";
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        payload,
    );
    client_inject.send(packet.clone()).unwrap();

    // It should surface at the server's tunnel side after the handshake completes.
    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out waiting for packet across tunnel")
        .expect("server tun channel closed");

    assert_eq!(
        received, packet,
        "packet must traverse the tunnel unchanged"
    );
}

#[tokio::test]
async fn tunnel_works_over_obfuscated_transport() {
    // Stealth mode: same real WireGuard handshake + data path, but both ends wrap their
    // datagrams in the obfuscation layer with a shared key. On the wire there is no
    // WireGuard fingerprint at all.
    let obfs_key = [0x5a; 32];
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    );

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"stealth tunnel works",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; obfuscated tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);
}

#[tokio::test]
async fn tunnel_secured_by_post_quantum_psk() {
    // Post-quantum hybrid: an ML-KEM exchange derives a shared secret that both ends use
    // as the WireGuard preshared key, layered on top of x25519. The tunnel must come up
    // with the PQ-derived PSK on both sides (a mismatch would fail the handshake).
    let (server_seed, server_pub_pq) = oxide_pq::generate();
    let (ciphertext, client_shared) = oxide_pq::encapsulate(&server_pub_pq).unwrap();
    let server_shared = oxide_pq::decapsulate(&server_seed, &ciphertext).unwrap();
    assert_eq!(client_shared, server_shared, "KEM secrets must agree");
    let psk = client_shared; // 32 bytes -> WireGuard PSK slot

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: Some(psk),
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::plain(server_udp),
        server_tun,
    );

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: Some(psk),
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::plain(client_udp),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"post-quantum tunnel works",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; PQ-PSK tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);
}

#[tokio::test]
async fn tunnel_works_over_tls_mimicry() {
    // Protocol mimicry (stealth tier 2): the same real WireGuard handshake + data path,
    // but carried over a TCP flow that looks like a TLS/HTTPS session. On the wire a
    // censor sees a ClientHello with an SNI, a ServerHello, and application_data records.
    let key = [0x33u8; 32];
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    // Server listens (mimic TLS); client connects to its address.
    let server_mimic = MimicTransport::bind("127.0.0.1:0".parse().unwrap(), key)
        .await
        .unwrap();
    let server_addr = server_mimic.local_addr().unwrap();
    let client_mimic = MimicTransport::connect(server_addr, key).await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::mimic(server_mimic),
        server_tun,
    );

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::mimic(client_mimic),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"tunnel disguised as https",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; TLS-mimicry tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);
}

#[tokio::test]
async fn tunnel_works_over_quic_mimicry() {
    // QUIC mimicry (UDP-native, no TCP-over-TCP): the same real WireGuard tunnel, but on
    // the wire it looks like an HTTP/3 (QUIC) session — a long-header Initial with an
    // embedded ClientHello, then short-header packets.
    let key = [0x44u8; 32];
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::quic_mimic(server_udp, key),
        server_tun,
    );

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::quic_mimic(client_udp, key),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"tunnel disguised as http3",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; QUIC-mimicry tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);
}

#[tokio::test]
async fn tunnel_works_with_daita_shaping() {
    // DAITA (traffic-analysis defence): the same real WireGuard tunnel, but the client
    // shapes its egress into a constant-rate stream of fixed-size cells (cover cells fill
    // idle slots) carried inside the obfs frame. The server speaks the cell framing and
    // drops cover before boringtun. We assert (1) a real packet still crosses, and (2)
    // once it has, the steady cover stream does NOT leak anything to the server's tunnel.
    let obfs_key = [0x7c; 32];
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let slot = Duration::from_millis(2); // fast cadence so the handshake completes quickly

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Server: obfs transport + DAITA framing (wrap cells, drop inbound cover).
    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    )
    .with_daita(Daita::framing(cell_size));

    // Client: obfs transport + DAITA shaping (constant-rate cells + cover).
    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    )
    .with_daita(Daita::shaping(cell_size, slot));

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"shaped tunnel works",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; DAITA-shaped tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);

    // The client keeps emitting cover cells every slot even with no more real traffic.
    // The server must recognize and drop them before boringtun, so nothing further should
    // reach its tunnel side within a window spanning many cover cells.
    let leaked = tokio::time::timeout(Duration::from_millis(300), srv_capture.recv()).await;
    assert!(
        leaked.is_err(),
        "cover cells must be dropped, not surface on the server's tunnel"
    );
}

#[tokio::test]
async fn daita_carries_a_full_mtu_packet() {
    // Regression (2026-12-23): with DAITA on, the tunnel MTU stayed at 1420, but a 1420-byte
    // packet + 32 bytes of WireGuard overhead does not fit a 1437-byte cell payload. The
    // shaper dropped every full-size packet, so pings worked and bulk TCP got 0 bytes through.
    // `InterfaceConfig::mtu()` now clamps to DAITA_MAX_MTU. Pin that constant from both sides:
    // a DAITA_MAX_MTU packet must cross, and one byte more must not.
    use oxide_common::config::InterfaceConfig;
    assert_eq!(InterfaceConfig::MAX_MTU as usize, oxide_wg_core::MAX_MTU);
    let max_mtu = InterfaceConfig::DAITA_MAX_MTU as usize;
    let obfs_key = [0x5a; 32];
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let slot = Duration::from_millis(2);

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);
    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    )
    .with_daita(Daita::framing(cell_size));

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    )
    .with_daita(Daita::shaping(cell_size, slot));

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let (src, dst) = (Ipv4Addr::new(10, 8, 0, 2), Ipv4Addr::new(10, 8, 0, 1));
    let full = ipv4_packet(src, dst, &vec![0xab; max_mtu - 20]);
    assert_eq!(full.len(), max_mtu);
    client_inject.send(full.clone()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("a DAITA_MAX_MTU packet must cross the DAITA tunnel")
        .expect("server tun channel closed");
    assert_eq!(received, full);

    let too_big = ipv4_packet(src, dst, &vec![0xcd; max_mtu - 20 + 1]);
    client_inject.send(too_big).unwrap();
    let leaked = tokio::time::timeout(Duration::from_millis(500), srv_capture.recv()).await;
    assert!(
        leaked.is_err(),
        "DAITA_MAX_MTU is not tight: a packet one byte larger still fit in a cell"
    );
}

#[tokio::test]
async fn daita_counts_cover_and_real() {
    // The runtime DAITA counters (EngineStats) reflect the defence actually running: the
    // shaping client emits cover cells on idle slots and a real cell for a datagram, and the
    // framing server drops the client's inbound cover cells.
    let obfs_key = [0x3a; 32];
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let slot = Duration::from_millis(2);

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    )
    .with_daita(Daita::framing(cell_size));

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    )
    .with_daita(Daita::shaping(cell_size, slot));

    // Grab handles BEFORE run() consumes the engines.
    let server_handle = server.handle();
    let client_handle = client.handle();
    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Drive one real datagram through so a real cell is emitted, then let cover accrue.
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"counted",
    );
    client_inject.send(packet.clone()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; DAITA tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);

    // Let many cover slots elapse (slot = 2ms).
    tokio::time::sleep(Duration::from_millis(200)).await;

    let cs = client_handle.stats();
    assert!(
        cs.daita_tx_real >= 1,
        "client should have emitted a real cell"
    );
    assert!(
        cs.daita_tx_cover > 0,
        "idle shaping client should emit cover cells"
    );

    let ss = server_handle.stats();
    assert!(
        ss.daita_rx_cover_dropped > 0,
        "framing server should drop the client's inbound cover cells"
    );
}

#[tokio::test]
async fn daita_shapes_bidirectionally() {
    // Bidirectional 4A: BOTH ends shape. The server no longer merely frames replies — it
    // generates its own paced cover toward each client, so server→client is protected too.
    // We assert (1) a server→client real packet still crosses the shaped path, (2) the server
    // emits its own cover cells, and (3) the client drops the server's inbound cover.
    let obfs_key = [0x5e; 32];
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let slot = Duration::from_millis(2);

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Server ALSO shapes now (was framing-only).
    let (server_tun, srv_inject, _srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    )
    .with_daita(Daita::shaping(cell_size, slot));

    let (client_tun, client_inject, mut cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    )
    .with_daita(Daita::shaping(cell_size, slot));

    let server_handle = server.handle();
    let client_handle = client.handle();
    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Bring the tunnel up client→server first so the server learns the client's endpoint,
    // then send a real packet server→client and require it over the shaped path.
    let up = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"up",
    );
    client_inject.send(up).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let down = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 1),
        Ipv4Addr::new(10, 8, 0, 2),
        b"down over the shaped path",
    );
    srv_inject.send(down.clone()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(10), cli_capture.recv())
        .await
        .expect("timed out; server→client shaped path never delivered")
        .expect("client tun channel closed");
    assert_eq!(received, down);

    // Let cover accrue both ways.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let ss = server_handle.stats();
    assert!(
        ss.daita_tx_cover > 0,
        "server should emit its OWN cover cells (bidirectional shaping)"
    );
    assert!(
        ss.daita_tx_real >= 1,
        "server should have emitted a real cell for the down packet"
    );

    let cs = client_handle.stats();
    assert!(
        cs.daita_rx_cover_dropped > 0,
        "shaping client should drop the server's inbound cover cells"
    );
}

#[tokio::test]
async fn peer_added_at_runtime_comes_up() {
    // Same as above, but the server starts with NO peers and the client is added
    // live through the EngineHandle after the engine is already running — the path
    // the control plane uses when a device registers.
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Use the rate-limited server constructor so the DoS RateLimiter path is exercised;
    // a normal handshake must still complete under it.
    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build_server(
        &server_priv,
        vec![],
        Transport::plain(server_udp),
        server_tun,
        100,
    );
    let server_handle = server.handle();

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::plain(client_udp),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Register the client on the running server, as the control plane would.
    server_handle.add_peer(PeerParams {
        public_key: client_pub,
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
        persistent_keepalive: None,
    });

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"added at runtime",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; runtime-added peer never came up")
        .expect("server tun channel closed");

    assert_eq!(received, packet);

    // The server should now report one live peer (used for load-based selection) and
    // non-zero throughput (used for the client agent/TUI status).
    let stats = server_handle.stats();
    assert_eq!(stats.total_peers, 1);
    assert_eq!(stats.active_peers, 1);
    assert!(stats.tx_bytes > 0 || stats.rx_bytes > 0);
}

/// 2E: a busy server must resolve an established session's data packets by receiver
/// index — a direct lookup — instead of trying every peer per datagram. We stand up a
/// real tunnel, pad the server with many decoy peers so a full scan would be expensive,
/// then assert that steady-state traffic costs ~one decapsulate attempt per packet.
#[tokio::test]
async fn established_session_routes_by_index_without_scanning_all_peers() {
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::plain(server_udp),
        server_tun,
    );
    let server_handle = server.handle();

    // Pad the server with decoy peers (distinct keys + allowed_ips). A pre-2E full scan
    // would try these before the real peer on every datagram; index routing never does.
    const DECOYS: usize = 40;
    for i in 0..DECOYS {
        let decoy = public_from_secret(&generate_secret());
        server_handle.add_peer(PeerParams {
            public_key: decoy,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![format!("10.99.{}.{}/32", i / 256, i % 256).parse().unwrap()],
            persistent_keepalive: None,
        });
    }

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            // No keepalive: keeps steady-state inbound to exactly the packets we inject,
            // so the probe delta is deterministic.
            persistent_keepalive: None,
        }],
        Transport::plain(client_udp),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let send_and_await = |n: u8| {
        let inject = client_inject.clone();
        let packet = ipv4_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::new(10, 8, 0, 1),
            &[b'x', n],
        );
        inject.send(packet.clone()).unwrap();
        packet
    };

    // Warm up: the first data packet completes the handshake and pays the one-time
    // fallback scan that learns index -> peer. Everything after must route directly.
    let warm = send_and_await(0);
    let got = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("warmup packet never traversed the tunnel")
        .expect("server tun channel closed");
    assert_eq!(got, warm);

    let probes_before = server_handle.decap_probes();

    // Steady state: send K more packets; each should resolve on the first candidate.
    const K: u8 = 5;
    for n in 1..=K {
        let sent = send_and_await(n);
        let got = tokio::time::timeout(Duration::from_secs(5), srv_capture.recv())
            .await
            .expect("steady-state packet never traversed the tunnel")
            .expect("server tun channel closed");
        assert_eq!(got, sent);
    }

    let delta = server_handle.decap_probes() - probes_before;
    // Each of the K data packets costs exactly one probe (index hit). Allow a tiny slack
    // for any stray retransmit, but it must be nowhere near the O(peers) scan a broken
    // demux would incur (~K * DECOYS).
    assert!(
        delta >= K as u64 && delta <= K as u64 + 2,
        "expected ~{K} probes for {K} packets with {DECOYS} decoys, got {delta}"
    );
}

/// 2G: the WireGuard transport must work over an IPv6 underlay — same handshake and data
/// path, but the client dials the server over a v6 UDP socket (`[::1]`). The inner packet is
/// still IPv4, proving the tunnel is agnostic to the underlay's address family.
#[tokio::test]
async fn tunnel_carries_a_packet_over_ipv6_underlay() {
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    // IPv6 loopback sockets — the underlay is v6 end to end.
    let server_udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    assert!(server_addr.is_ipv6(), "server must bind a v6 socket");
    let client_udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::plain(server_udp),
        server_tun,
    );

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr), // a v6 endpoint
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::plain(client_udp),
        client_tun,
    );

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"wireguard over ipv6",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; tunnel never delivered over the v6 underlay")
        .expect("server tun channel closed");
    assert_eq!(
        received, packet,
        "packet must traverse the v6-underlay tunnel unchanged"
    );
}

#[tokio::test]
async fn psk_rotates_at_runtime_without_reconnect() {
    // 4B continuous rekey: rotate the preshared key on a live tunnel. boringtun fixes the PSK at
    // Tunn::new, so `replace_peer` recreates the session; when BOTH ends rotate to the same new
    // PSK a fresh handshake brings traffic back, and a one-sided rotation must break (proving the
    // PSK is actually enforced end to end). The TUN/engine stay up throughout — no reconnect.
    let psk_a = [0xA1u8; 32];
    let psk_b = [0xB2u8; 32];

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Peer params per end; only the PSK changes on rotation.
    let server_peer = |psk: [u8; 32]| PeerParams {
        public_key: client_pub,
        preshared_key: Some(psk),
        endpoint: None, // server learns the client's endpoint from inbound packets
        allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
        persistent_keepalive: None,
    };
    let client_peer = |psk: [u8; 32]| PeerParams {
        public_key: server_pub,
        preshared_key: Some(psk),
        endpoint: Some(server_addr),
        allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
        persistent_keepalive: Some(5),
    };

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![server_peer(psk_a)],
        Transport::plain(server_udp),
        server_tun,
    );
    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![client_peer(psk_a)],
        Transport::plain(client_udp),
        client_tun,
    );

    let server_h = server.handle();
    let client_h = client.handle();
    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Helper: inject a packet at the client and wait (bounded) for it at the server.
    async fn crosses(
        inject: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        capture: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        within: Duration,
    ) -> bool {
        let pkt = ipv4_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::new(10, 8, 0, 1),
            b"rekey probe",
        );
        // Send a few times so a handshake has slots to complete within the window.
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let _ = inject.send(pkt.clone());
            match tokio::time::timeout(Duration::from_millis(250), capture.recv()).await {
                Ok(Some(got)) => return got == pkt,
                _ if tokio::time::Instant::now() >= deadline => return false,
                _ => continue,
            }
        }
    }

    // PSK_A works.
    assert!(
        crosses(&client_inject, &mut srv_capture, Duration::from_secs(10)).await,
        "tunnel must work with the initial PSK"
    );

    // Rotate BOTH ends to PSK_B → a fresh handshake resumes traffic.
    client_h.replace_peer(client_peer(psk_b));
    server_h.replace_peer(server_peer(psk_b));
    assert!(
        crosses(&client_inject, &mut srv_capture, Duration::from_secs(10)).await,
        "tunnel must resume after both ends rotate to the new PSK"
    );

    // Rotate ONLY the client (server still on PSK_B) → mismatch, no traffic.
    client_h.replace_peer(client_peer([0xC3u8; 32]));
    assert!(
        !crosses(&client_inject, &mut srv_capture, Duration::from_secs(2)).await,
        "a one-sided PSK rotation must break the tunnel (PSK is enforced)"
    );
}

/// A client and a server with the same first PSK, and packet flows in both directions.
struct RotationLab {
    client: EngineHandle<MockTun>,
    server: EngineHandle<MockTun>,
    client_peer: PeerParams,
    server_peer: PeerParams,
    /// Injected packets, and packets that arrived, for each direction.
    up: (UnboundedSender<Vec<u8>>, UnboundedReceiver<Vec<u8>>),
    down: (UnboundedSender<Vec<u8>>, UnboundedReceiver<Vec<u8>>),
}

impl RotationLab {
    async fn new() -> Self {
        let (server_priv, client_priv) = (generate_secret(), generate_secret());
        let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_peer = PeerParams {
            public_key: public_from_secret(&server_priv),
            preshared_key: Some([1; 32]),
            endpoint: Some(server_udp.local_addr().unwrap()),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        };
        let server_peer = PeerParams {
            public_key: public_from_secret(&client_priv),
            preshared_key: Some([1; 32]),
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        };
        let (server_tun, down_tx, up_rx) = MockTun::pair();
        let (client_tun, up_tx, down_rx) = MockTun::pair();
        let server = Engine::build(
            &server_priv,
            vec![server_peer.clone()],
            Transport::plain(server_udp),
            server_tun,
        );
        let client = Engine::build(
            &client_priv,
            vec![client_peer.clone()],
            Transport::plain(client_udp),
            client_tun,
        );
        let mut lab = RotationLab {
            client: client.handle(),
            server: server.handle(),
            client_peer,
            server_peer,
            up: (up_tx, up_rx),
            down: (down_tx, down_rx),
        };
        tokio::spawn(server.run());
        tokio::spawn(client.run());
        // The first packets can wait for the handshake. Do not count them.
        let end = tokio::time::Instant::now() + Duration::from_secs(10);
        while lab.run(Duration::from_millis(200)).await != (0, 0) {
            assert!(tokio::time::Instant::now() < end, "no first tunnel");
        }
        lab
    }

    fn with_psk(peer: &PeerParams, psk: [u8; 32]) -> PeerParams {
        PeerParams {
            preshared_key: Some(psk),
            ..peer.clone()
        }
    }

    /// Send one packet each 10 ms in each direction for `time`. Returns the lost packets
    /// (client to server, server to client).
    async fn run(&mut self, time: Duration) -> (usize, usize) {
        let (client, server) = (Ipv4Addr::new(10, 8, 0, 2), Ipv4Addr::new(10, 8, 0, 1));
        let sent = (time.as_millis() / 10) as usize;
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        for _ in 0..sent {
            tick.tick().await;
            let _ = self.up.0.send(ipv4_packet(client, server, b"up"));
            let _ = self.down.0.send(ipv4_packet(server, client, b"down"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let count =
            |rx: &mut UnboundedReceiver<Vec<u8>>| std::iter::from_fn(|| rx.try_recv().ok()).count();
        (
            sent.saturating_sub(count(&mut self.up.1)),
            sent.saturating_sub(count(&mut self.down.1)),
        )
    }
}

/// The server learns a new PSK only at its next poll, so the ends never rotate at one time.
#[tokio::test]
async fn psk_rotation_loses_no_packet_when_the_ends_rotate_at_different_times() {
    for client_first in [true, false] {
        let mut lab = RotationLab::new().await;
        let overlap = Duration::from_secs(8);
        let before = lab.client.stats();
        let client_peer = RotationLab::with_psk(&lab.client_peer, [2; 32]);
        let server_peer = RotationLab::with_psk(&lab.server_peer, [2; 32]);

        if client_first {
            lab.client.rotate_psk_with_overlap(client_peer, overlap);
        } else {
            lab.server
                .rotate_psk_with_overlap(server_peer.clone(), overlap);
        }
        let lost = lab.run(Duration::from_secs(2)).await;
        assert_eq!(
            lost,
            (0, 0),
            "one end rotated, client first: {client_first}"
        );
        // The watchdog of the client reads this age. `None` would end the tunnel.
        assert!(lab.client.stats().handshake_age_secs.is_some());

        if client_first {
            lab.server.rotate_psk_with_overlap(server_peer, overlap);
        } else {
            let client_peer = RotationLab::with_psk(&lab.client_peer, [2; 32]);
            lab.client.rotate_psk_with_overlap(client_peer, overlap);
        }
        // Longer than the overlap: at the end, only a session with the new PSK can work.
        let lost = lab.run(overlap + Duration::from_secs(1)).await;
        assert_eq!(
            lost,
            (0, 0),
            "both ends rotated, client first: {client_first}"
        );
        let after = lab.client.stats();
        assert!(after.tx_bytes > before.tx_bytes && after.rx_bytes > before.rx_bytes);
    }
}

#[tokio::test]
async fn the_old_session_ends_with_the_overlap() {
    let mut lab = RotationLab::new().await;
    let peer = RotationLab::with_psk(&lab.client_peer, [3; 32]);
    lab.client
        .rotate_psk_with_overlap(peer, Duration::from_secs(1));
    assert_eq!(lab.run(Duration::from_millis(500)).await, (0, 0));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (up, down) = lab.run(Duration::from_millis(500)).await;
    assert_eq!((up, down), (50, 50), "the server never got the new PSK");
}

/// The timer wakes a little late for each slot. Those errors must not add up to a lower rate.
#[tokio::test]
async fn daita_keeps_the_configured_cell_rate() {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun, _inject, _capture) = MockTun::pair();
    let engine = Engine::build(
        &generate_secret(),
        vec![PeerParams {
            public_key: public_from_secret(&generate_secret()),
            preshared_key: None,
            endpoint: Some(sink.local_addr().unwrap()),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(udp, [0x7c; 32]),
        tun,
    )
    .with_daita(Daita::shaping(
        oxide_daita::DEFAULT_CELL_SIZE,
        Duration::from_millis(5),
    ));
    let handle = engine.handle();
    tokio::spawn(engine.run());
    let cells = || {
        let s = handle.stats();
        s.daita_tx_real + s.daita_tx_cover
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (start, before) = (std::time::Instant::now(), cells());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let expected = start.elapsed().as_secs_f64() * 200.0;
    let sent = (cells() - before) as f64;
    assert!(
        (sent / expected - 1.0).abs() < 0.05,
        "{sent} cells, expected {expected:.0}"
    );
}

#[tokio::test]
async fn tunnel_works_with_adaptive_daita_pacing() {
    // 4A: the client shapes egress with the ADAPTIVE pacer (jittered timing + idle taper) instead
    // of a fixed slot. Same real WireGuard tunnel; assert a packet still crosses and the server
    // still drops the (now adaptively-paced) cover cells.
    let obfs_key = [0x9d; 32];
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let slot = Duration::from_millis(2); // fast base cadence so the handshake completes quickly

    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);

    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![PeerParams {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.8.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::obfuscated(server_udp, obfs_key),
        server_tun,
    )
    .with_daita(Daita::framing(cell_size));

    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["10.8.0.0/24".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::obfuscated(client_udp, obfs_key),
        client_tun,
    )
    .with_daita(Daita::shaping_adaptive(cell_size, slot));

    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"adaptive daita works",
    );
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; adaptively-paced DAITA tunnel never delivered")
        .expect("server tun channel closed");
    assert_eq!(received, packet);

    // Cover cells (now adaptively paced) must still be recognized and dropped, not surfaced.
    let leaked = tokio::time::timeout(Duration::from_millis(300), srv_capture.recv()).await;
    assert!(
        leaked.is_err(),
        "adaptive cover must be dropped, not leak to the tunnel"
    );
}

fn params(
    key: oxide_common::PublicKey,
    endpoint: Option<std::net::SocketAddr>,
    ip: &str,
) -> PeerParams {
    PeerParams {
        public_key: key,
        preshared_key: None,
        endpoint,
        allowed_ips: vec![ip.parse().unwrap()],
        persistent_keepalive: None,
    }
}

async fn loopback() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// A datagram without a valid key must not change where the engine sends the traffic of a peer.
#[tokio::test]
async fn an_unauthenticated_datagram_does_not_move_an_endpoint() {
    let (server_priv, client_priv) = (generate_secret(), generate_secret());
    let server_pub = public_from_secret(&server_priv);
    let (server_udp, client_udp) = (loopback().await, loopback().await);
    let server_addr = server_udp.local_addr().unwrap();
    let client_addr = client_udp.local_addr().unwrap();
    let (server_tun, server_inject, mut server_capture) = MockTun::pair();
    let (client_tun, client_inject, mut client_capture) = MockTun::pair();
    let server = Engine::build_server(
        &server_priv,
        vec![params(
            public_from_secret(&client_priv),
            None,
            "10.8.0.2/32",
        )],
        Transport::plain(server_udp),
        server_tun,
        0, // always under load, so each handshake needs a cookie
    );
    let client = Engine::build(
        &client_priv,
        vec![params(server_pub, Some(server_addr), "10.8.0.0/24")],
        Transport::plain(client_udp),
        client_tun,
    );
    tokio::spawn(server.run());
    tokio::spawn(client.run());

    let (inside, outside) = (Ipv4Addr::new(10, 8, 0, 1), Ipv4Addr::new(10, 8, 0, 2));
    client_inject
        .send(ipv4_packet(outside, inside, b"up"))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), server_capture.recv())
        .await
        .expect("no tunnel");

    // A stranger who knows only the public keys. The last message is a correct handshake
    // initiation from an unknown key, so the server answers it with a cookie.
    let attacker = loopback().await;
    let mut unknown = boringtun::noise::Tunn::new(
        boringtun::x25519::StaticSecret::from([7u8; 32]),
        boringtun::x25519::PublicKey::from(server_pub.0),
        None,
        None,
        0,
        None,
    );
    let mut buf = [0u8; 256];
    let boringtun::noise::TunnResult::WriteToNetwork(initiation) =
        unknown.format_handshake_initiation(&mut buf, false)
    else {
        panic!("no initiation");
    };
    let messages: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        [vec![3, 0, 0, 0], vec![0; 60]].concat(),
        [vec![4, 0, 0, 0], vec![0; 28]].concat(),
        initiation.to_vec(),
    ];
    for message in &messages {
        for target in [server_addr, client_addr] {
            attacker.send_to(message, target).await.unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    for (inject, capture, packet) in [
        (
            &server_inject,
            &mut client_capture,
            ipv4_packet(inside, outside, b"down"),
        ),
        (
            &client_inject,
            &mut server_capture,
            ipv4_packet(outside, inside, b"up"),
        ),
    ] {
        inject.send(packet.clone()).unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), capture.recv()).await;
        assert_eq!(
            received.expect("the traffic went to the attacker"),
            Some(packet)
        );
    }
    // The attacker got the cookie reply (type 3) and no traffic.
    let mut got = Vec::new();
    while let Ok((_, _)) = attacker.try_recv_from(&mut buf) {
        got.push(buf[0]);
    }
    assert_eq!(got, [3]);
}

/// A cookie reply that is correct also does not move an endpoint. To make one, a person needs only
/// the public key of the server and a recorded initiation.
#[tokio::test]
async fn a_correct_cookie_reply_does_not_move_an_endpoint() {
    use boringtun::noise::{rate_limiter::RateLimiter, TunnResult};
    let (server_priv, client_priv) = (generate_secret(), generate_secret());
    let server_pub = public_from_secret(&server_priv);
    // This socket has the address of the server. It records the messages and does not answer.
    let server = loopback().await;
    let client_udp = loopback().await;
    let client_addr = client_udp.local_addr().unwrap();
    let (client_tun, client_inject, _client_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![params(
            server_pub,
            Some(server.local_addr().unwrap()),
            "10.8.0.0/24",
        )],
        Transport::plain(client_udp),
        client_tun,
    );
    tokio::spawn(client.run());
    client_inject
        .send(ipv4_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::new(10, 8, 0, 1),
            b"up",
        ))
        .unwrap();
    let mut buf = [0u8; 256];
    let mut initiation = async || {
        let received = server.recv_from(&mut buf);
        let (n, _) = tokio::time::timeout(Duration::from_secs(10), received)
            .await
            .expect("the handshake went to the attacker")
            .unwrap();
        assert_eq!((n, buf[0]), (148, 1), "not a handshake initiation");
        buf[..n].to_vec()
    };
    let recorded = initiation().await;
    let no_cookie = [0u8; 16];
    assert_eq!(recorded[132..], no_cookie);

    let attacker = loopback().await;
    // The limit is 0, so each handshake gets a cookie.
    let limiter = RateLimiter::new(&boringtun::x25519::PublicKey::from(server_pub.0), 0);
    let mut out = [0u8; 256];
    let Err(TunnResult::WriteToNetwork(cookie)) =
        limiter.verify_packet(Some(client_addr.ip()), &recorded, &mut out)
    else {
        panic!("no cookie reply");
    };
    attacker.send_to(cookie, client_addr).await.unwrap();

    // The client tries again after 5 s. The second MAC shows that it accepted the cookie.
    let next = initiation().await;
    assert_ne!(next[132..], no_cookie, "the cookie was not correct");
}

/// A PSK rotation makes a new `Tunn`, which does not know the old handshakes. A restart has the
/// same effect.
#[tokio::test]
async fn a_recorded_initiation_does_not_move_an_endpoint_after_a_rotation() {
    use boringtun::noise::{Tunn, TunnResult};
    let (server_priv, client_priv) = (generate_secret(), generate_secret());
    let server_udp = loopback().await;
    let server_addr = server_udp.local_addr().unwrap();
    let (server_tun, server_inject, _server_capture) = MockTun::pair();
    let peer = params(public_from_secret(&client_priv), None, "10.8.0.2/32");
    let server = Engine::build(
        &server_priv,
        vec![peer.clone()],
        Transport::plain(server_udp),
        server_tun,
    );
    let handle = server.handle();
    tokio::spawn(server.run());

    let client = loopback().await;
    let mut tunn = Tunn::new(
        boringtun::x25519::StaticSecret::from(*client_priv.as_bytes()),
        boringtun::x25519::PublicKey::from(public_from_secret(&server_priv).0),
        None,
        None,
        1,
        None,
    );
    let (mut raw, mut out) = ([0u8; 2048], [0u8; 2048]);
    let TunnResult::WriteToNetwork(initiation) = tunn.format_handshake_initiation(&mut out, false)
    else {
        panic!("no initiation");
    };
    let recorded = initiation.to_vec();
    client.send_to(&recorded, server_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut raw).await.unwrap();
    // The answer to the handshake response is a keepalive, the first message on the session.
    let TunnResult::WriteToNetwork(keepalive) = tunn.decapsulate(None, &raw[..n], &mut out) else {
        panic!("no session");
    };
    client.send_to(keepalive, server_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    handle.rotate_psk(PeerParams {
        preshared_key: Some([7; 32]),
        ..peer
    });
    let attacker = loopback().await;
    attacker.send_to(&recorded, server_addr).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(2), attacker.recv_from(&mut raw)).await;
    answer.expect("the server refused the initiation").unwrap();
    assert_eq!(raw[0], 2, "not a handshake response");

    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 1),
        Ipv4Addr::new(10, 8, 0, 2),
        b"down",
    );
    server_inject.send(packet.clone()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut raw)).await;
    let (n, _) = received.expect("the traffic went to the attacker").unwrap();
    let TunnResult::WriteToTunnelV4(got, _) = tunn.decapsulate(None, &raw[..n], &mut out) else {
        panic!("not a packet of the session");
    };
    assert_eq!(got, packet);
}

/// Each transport adds its own headers to a WireGuard datagram, and its buffers must have room for
/// them.
#[tokio::test]
async fn each_transport_carries_a_packet_of_the_maximum_mtu() {
    let key = [0x55; 32];
    for name in ["plain", "obfs", "quic", "mimic"] {
        let any = "127.0.0.1:0".parse().unwrap();
        let (server, server_addr, client) = if name == "mimic" {
            let server = MimicTransport::bind(any, key).await.unwrap();
            let addr = server.local_addr().unwrap();
            let client = MimicTransport::connect(addr, key).await.unwrap();
            (Transport::mimic(server), addr, Transport::mimic(client))
        } else {
            let wrap = |socket| match name {
                "plain" => Transport::plain(socket),
                "obfs" => Transport::obfuscated(socket, key),
                _ => Transport::quic_mimic(socket, key),
            };
            let server = loopback().await;
            // All the traffic goes through a multihop relay.
            let relay = loopback().await;
            let relay_addr = relay.local_addr().unwrap();
            tokio::spawn(oxide_relay::Relay::new(relay, server.local_addr().unwrap()).run());
            (wrap(server), relay_addr, wrap(loopback().await))
        };
        let (server_priv, client_priv) = (generate_secret(), generate_secret());
        let (server_tun, server_inject, mut server_capture) = MockTun::pair();
        let (client_tun, client_inject, mut client_capture) = MockTun::pair();
        let server_peer = params(public_from_secret(&client_priv), None, "10.8.0.2/32");
        let client_peer = params(
            public_from_secret(&server_priv),
            Some(server_addr),
            "10.8.0.0/24",
        );
        let server = Engine::build(&server_priv, vec![server_peer], server, server_tun);
        let client = Engine::build(&client_priv, vec![client_peer], client, client_tun);
        tokio::spawn(server.run());
        tokio::spawn(client.run());

        let (inside, outside) = (Ipv4Addr::new(10, 8, 0, 1), Ipv4Addr::new(10, 8, 0, 2));
        let full = |src, dst| {
            let headers = ipv4_packet(src, dst, b"").len();
            ipv4_packet(src, dst, &vec![7; oxide_wg_core::MAX_MTU - headers])
        };
        for (inject, capture, packet) in [
            (&client_inject, &mut server_capture, full(outside, inside)),
            (&server_inject, &mut client_capture, full(inside, outside)),
        ] {
            assert_eq!(packet.len(), oxide_wg_core::MAX_MTU);
            inject.send(packet.clone()).unwrap();
            let received = tokio::time::timeout(Duration::from_secs(4), capture.recv()).await;
            let received = received.unwrap_or_else(|_| panic!("{name} lost the packet"));
            assert_eq!(received, Some(packet), "{name}");
        }
    }
}

/// One handshake costs one unit of the limit and one decryption, for each number of peers.
#[tokio::test]
async fn a_handshake_does_not_cost_more_with_many_peers() {
    const LIMIT: u64 = 20;
    let (server_priv, client_priv) = (generate_secret(), generate_secret());
    let server_udp = loopback().await;
    let server_addr = server_udp.local_addr().unwrap();
    let mut peers: Vec<PeerParams> = (0..300u32)
        .map(|i| {
            let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 9, 0, 0)) + i);
            params(
                public_from_secret(&generate_secret()),
                None,
                &format!("{ip}/32"),
            )
        })
        .collect();
    peers.push(params(
        public_from_secret(&client_priv),
        None,
        "10.8.0.2/32",
    ));
    let (server_tun, _inject, mut capture) = MockTun::pair();
    let server = Engine::build_server(
        &server_priv,
        peers,
        Transport::plain(server_udp),
        server_tun,
        LIMIT,
    );
    let handle = server.handle();
    tokio::spawn(server.run());

    let (client_tun, inject, _capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![params(
            public_from_secret(&server_priv),
            Some(server_addr),
            "10.8.0.0/24",
        )],
        Transport::plain(loopback().await),
        client_tun,
    );
    tokio::spawn(client.run());
    let packet = ipv4_packet(Ipv4Addr::new(10, 8, 0, 2), Ipv4Addr::new(10, 8, 0, 1), b"x");
    inject.send(packet.clone()).unwrap();
    // Less than the 5 s after which the client sends the handshake again.
    let received = tokio::time::timeout(Duration::from_secs(4), capture.recv()).await;
    assert_eq!(
        received.expect("the limit refused one handshake"),
        Some(packet)
    );
    assert!(handle.decap_probes() <= 4, "{}", handle.decap_probes());
}

/// boringtun panics if its output buffer is too small. A packet of the largest size must not stop
/// the engine, before the handshake (when boringtun keeps it) or after it.
#[tokio::test]
async fn a_packet_of_the_maximum_size_does_not_stop_the_engine() {
    let (server_priv, client_priv) = (generate_secret(), generate_secret());
    let server_udp = loopback().await;
    let server_addr = server_udp.local_addr().unwrap();
    let (server_tun, _inject, mut capture) = MockTun::pair();
    let (client_tun, inject, _capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![params(
            public_from_secret(&client_priv),
            None,
            "10.8.0.2/32",
        )],
        Transport::plain(server_udp),
        server_tun,
    );
    let client = Engine::build(
        &client_priv,
        vec![params(
            public_from_secret(&server_priv),
            Some(server_addr),
            "10.8.0.0/24",
        )],
        Transport::plain(loopback().await),
        client_tun,
    );
    tokio::spawn(server.run());
    let run = tokio::spawn(client.run());
    let packet = |len| {
        let (src, dst) = (Ipv4Addr::new(10, 8, 0, 2), Ipv4Addr::new(10, 8, 0, 1));
        ipv4_packet(src, dst, &vec![7; len])
    };
    for round in ["before the handshake", "after the handshake"] {
        inject.send(packet(4000)).unwrap(); // the engine reads its first 2048 bytes
        inject.send(packet(10)).unwrap();
        let received = tokio::time::timeout(Duration::from_secs(10), async {
            while capture.recv().await != Some(packet(10)) {}
        });
        assert!(received.await.is_ok() && !run.is_finished(), "{round}");
    }
}

/// The client's watchdog reads the age of the handshake. boringtun renews a session only after
/// data, so an idle tunnel got one old session and the client declared a healthy link dead.
#[tokio::test]
async fn an_idle_tunnel_renews_its_session() {
    let server_priv = generate_secret();
    let client_priv = generate_secret();
    let server_udp = loopback().await;
    let server_addr = server_udp.local_addr().unwrap();

    let (server_tun, _srv_inject, _srv_capture) = MockTun::pair();
    let server = Engine::build(
        &server_priv,
        vec![params(
            public_from_secret(&client_priv),
            None,
            "10.8.0.2/32",
        )],
        Transport::plain(server_udp),
        server_tun,
    )
    .with_rekey_after(Duration::from_secs(2));
    let (client_tun, _cli_inject, _cli_capture) = MockTun::pair();
    let client = Engine::build(
        &client_priv,
        vec![PeerParams {
            persistent_keepalive: Some(1),
            ..params(
                public_from_secret(&server_priv),
                Some(server_addr),
                "10.8.0.0/24",
            )
        }],
        Transport::plain(loopback().await),
        client_tun,
    )
    .with_rekey_after(Duration::from_secs(2));
    let status = client.handle();
    tokio::spawn(server.run());
    tokio::spawn(client.run());

    // Longer than the rekey age by some seconds, with no packet from either side.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let age = status.stats().handshake_age_secs.expect("no handshake");
    assert!(age <= 3, "the session was not renewed: it is {age} s old");
}

/// The end with the keepalive can be the responder, for example after the server started a
/// handshake because a packet was lost. It must still renew, because the other end does not.
#[tokio::test]
async fn an_idle_responder_with_a_keepalive_renews_its_session() {
    let caller_priv = generate_secret();
    let listener_priv = generate_secret();
    let listener_udp = loopback().await;
    let listener_addr = listener_udp.local_addr().unwrap();

    let (tun, _inject, _capture) = MockTun::pair();
    let listener = Engine::build(
        &listener_priv,
        vec![PeerParams {
            persistent_keepalive: Some(1),
            ..params(public_from_secret(&caller_priv), None, "10.8.0.2/32")
        }],
        Transport::plain(listener_udp),
        tun,
    )
    .with_rekey_after(Duration::from_secs(2));
    let (tun, _inject2, _capture2) = MockTun::pair();
    let caller = Engine::build(
        &caller_priv,
        vec![params(
            public_from_secret(&listener_priv),
            Some(listener_addr),
            "10.8.0.0/24",
        )],
        Transport::plain(loopback().await),
        tun,
    );
    let status = listener.handle();
    tokio::spawn(listener.run());
    tokio::spawn(caller.run());

    tokio::time::sleep(Duration::from_secs(8)).await;
    let age = status.stats().handshake_age_secs.expect("no handshake");
    assert!(age <= 3, "the session was not renewed: it is {age} s old");
}
