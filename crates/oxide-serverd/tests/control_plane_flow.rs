//! Capstone M2 test, no root: control plane -> server peer reconcile -> real tunnel.
//!
//! 1. Stand up the control plane in-process.
//! 2. Register a VPN server and, under a fresh account, register a client device
//!    (which allocates its tunnel IP).
//! 3. Build a server engine with an empty peer table, then reconcile it from the
//!    control plane's peer list (exactly what `oxide-serverd`'s poll loop does).
//! 4. Build a client engine dialing the server, inject a packet at the client's
//!    tunnel side, and assert it surfaces at the server's — proving the whole M2
//!    path drives a genuine WireGuard tunnel.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use ipnet::IpNet;

use oxide_common::api::PeerEntry;
use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_control_client::ControlClient;
use oxide_control_plane::{add_server, db, serve, AppState, NewServer};
use oxide_wg_core::testutil::{ipv4_packet, MockTun};
use oxide_wg_core::{Engine, PeerParams, Transport};

fn temp_db_path() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir()
        .join(format!(
            "oxide-serverd-test-{}-{}.db",
            std::process::id(),
            n
        ))
        .to_string_lossy()
        .into_owned()
}

/// Mirrors `oxide-serverd`'s mapping of a control-plane peer entry to engine params.
fn peer_from_entry(e: &PeerEntry) -> PeerParams {
    PeerParams {
        public_key: e.public_key,
        preshared_key: None,
        endpoint: None,
        allowed_ips: e
            .allowed_ips
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        persistent_keepalive: None,
    }
}

#[tokio::test]
async fn control_plane_provisions_a_working_tunnel() {
    // --- control plane ---
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_priv = generate_secret();
    let server_pub = public_from_secret(&server_priv);
    let token = add_server(
        &pool,
        NewServer {
            id: "s1",
            public_key: &server_pub.to_base64(),
            endpoint: "127.0.0.1:51820", // endpoint value is irrelevant in this loopback test
            cidr: "10.8.0.0/24".parse().unwrap(),
            country: None,
            city: None,
            capacity: 0,
            dns: None,
            obfuscation_key: None,
            pq_public_key: None,
            transport: None,
            daita: false,
        },
    )
    .await
    .unwrap();

    let state = AppState::new(pool.clone());
    let cp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    tokio::spawn(async move { serve(cp_listener, state).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{cp_addr}"));

    // --- account + device registration ---
    let account = cc.create_account().await.unwrap();
    let client_priv = generate_secret();
    let client_pub = public_from_secret(&client_priv);
    let reg = cc
        .register_device(&account, client_pub, "s1", None)
        .await
        .unwrap();

    let assigned: IpNet = reg.assigned_ip.parse().unwrap();
    let IpAddr::V4(assigned_v4) = assigned.addr() else {
        panic!("expected v4")
    };
    let server_tunnel_v4: Ipv4Addr = reg.server.tunnel_ip.parse().unwrap();

    // --- server engine, reconciled from the control plane ---
    let server_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let (server_tun, _srv_inject, mut srv_capture) = MockTun::pair();
    let server_engine = Engine::build(
        &server_priv,
        vec![],
        Transport::plain(server_udp),
        server_tun,
    );
    let handle = server_engine.handle();
    tokio::spawn(server_engine.run());

    let peers = cc.fetch_peers("s1", &token).await.unwrap();
    handle.reconcile(peers.iter().map(peer_from_entry).collect());

    // --- client engine dialing the server ---
    let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (client_tun, client_inject, _cli_capture) = MockTun::pair();
    let client_engine = Engine::build(
        &client_priv,
        vec![PeerParams {
            public_key: server_pub,
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: Some(5),
        }],
        Transport::plain(client_udp),
        client_tun,
    );
    tokio::spawn(client_engine.run());

    // Inject a packet from the client's assigned IP to the server's tunnel IP.
    let packet = ipv4_packet(assigned_v4, server_tunnel_v4, b"m2 end to end");
    client_inject.send(packet.clone()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(10), srv_capture.recv())
        .await
        .expect("timed out; control-plane-provisioned tunnel never carried the packet")
        .expect("server tun channel closed");
    assert_eq!(received, packet);
}

/// A server engine on loopback with an empty peer table, as `oxide-serverd` starts it.
async fn start_server(
    key: &oxide_common::SecretKey,
) -> (
    std::net::SocketAddr,
    oxide_wg_core::EngineHandle<MockTun>,
    tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let (tun, inject, capture) = MockTun::pair();
    let engine = Engine::build(key, vec![], Transport::plain(udp), tun);
    let handle = engine.handle();
    tokio::spawn(async move {
        let _keep_tun_open = inject;
        engine.run().await
    });
    (addr, handle, capture)
}

/// Failover with one device key: server A, then server B, then A again. After each move the
/// new server carries a packet and the other server has no peer.
#[tokio::test]
async fn one_device_key_fails_over_between_servers() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let mut servers = Vec::new();
    for (id, cidr) in [("a", "10.1.0.0/24"), ("b", "10.2.0.0/24")] {
        let key = generate_secret();
        let (addr, handle, capture) = start_server(&key).await;
        let token = add_server(
            &pool,
            NewServer {
                id,
                public_key: &public_from_secret(&key).to_base64(),
                endpoint: &addr.to_string(),
                cidr: cidr.parse().unwrap(),
                country: None,
                city: None,
                capacity: 0,
                dns: None,
                obfuscation_key: None,
                pq_public_key: None,
                transport: None,
                daita: false,
            },
        )
        .await
        .unwrap();
        servers.push((id, token, handle, capture));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{cp_addr}"));
    let account = cc.create_account().await.unwrap();
    let device = generate_secret();

    for target in ["a", "b", "a"] {
        let reg = cc
            .register_device(&account, public_from_secret(&device), target, None)
            .await
            .unwrap();
        let assigned: IpNet = reg.assigned_ip.parse().unwrap();
        let IpAddr::V4(src) = assigned.addr() else {
            panic!("expected v4")
        };
        for (id, token, handle, _) in &servers {
            let peers = cc.fetch_peers(id, token).await.unwrap();
            assert_eq!(peers.len(), usize::from(*id == target), "peers on {id}");
            handle.reconcile(peers.iter().map(peer_from_entry).collect());
        }

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tun, inject, _capture) = MockTun::pair();
        let client = Engine::build(
            &device,
            vec![PeerParams {
                public_key: reg.server.public_key,
                preshared_key: None,
                endpoint: Some(reg.server.endpoint.parse().unwrap()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: Some(5),
            }],
            Transport::plain(udp),
            tun,
        );
        let running = tokio::spawn(client.run());
        let packet = ipv4_packet(
            src,
            reg.server.tunnel_ip.parse().unwrap(),
            target.as_bytes(),
        );
        inject.send(packet.clone()).unwrap();
        let (_, _, _, capture) = servers.iter_mut().find(|s| s.0 == target).unwrap();
        let received = tokio::time::timeout(Duration::from_secs(10), capture.recv())
            .await
            .unwrap_or_else(|_| panic!("server {target} never got the packet"))
            .unwrap();
        assert_eq!(received, packet);
        running.abort();
    }
}

/// A device that leaves and comes back between two polls can get a different tunnel IP. The
/// server must then accept packets from the new address.
#[tokio::test]
async fn reconcile_applies_a_changed_tunnel_ip() {
    let server_key = generate_secret();
    let (server_addr, handle, mut capture) = start_server(&server_key).await;
    let device = generate_secret();
    let entry = |ip: &str| PeerParams {
        public_key: public_from_secret(&device),
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![ip.parse().unwrap()],
        persistent_keepalive: None,
    };
    handle.reconcile(vec![entry("10.8.0.2/32")]);
    handle.reconcile(vec![entry("10.8.0.9/32")]);

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tun, inject, _capture) = MockTun::pair();
    let client = Engine::build(
        &device,
        vec![PeerParams {
            public_key: public_from_secret(&server_key),
            preshared_key: None,
            endpoint: Some(server_addr),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: None,
        }],
        Transport::plain(udp),
        tun,
    );
    tokio::spawn(client.run());
    let packet = ipv4_packet(
        "10.8.0.9".parse().unwrap(),
        "10.8.0.1".parse().unwrap(),
        b"new address",
    );
    inject.send(packet.clone()).unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), capture.recv())
        .await
        .expect("the server dropped the packet from the new address")
        .unwrap();
    assert_eq!(received, packet);
}
