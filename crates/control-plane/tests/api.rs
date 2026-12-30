//! End-to-end control-plane API test: mount the real router on an ephemeral port and
//! drive it through the actual `ControlClient` HTTP path. No root, no external infra.

use std::sync::atomic::{AtomicU32, Ordering};

use oxide_common::account::is_valid_account_number;
use oxide_common::api::{AdminAddServerRequest, MeshRegisterRequest, RegisterDeviceRequest};
use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_common::PublicKey;
use oxide_control_client::ControlClient;
use oxide_control_plane::{
    add_server, app, check_servers, db, purge_idle_devices, serve, AppState, Limits, NewServer,
    DEVICE_IDLE_SECS,
};

/// A heartbeat carrying just load + bandwidth (DAITA/demux counters default to 0).
fn hb(active_peers: u32, tx_bytes: u64, rx_bytes: u64) -> oxide_common::api::HeartbeatRequest {
    oxide_common::api::HeartbeatRequest {
        active_peers,
        tx_bytes,
        rx_bytes,
        ..Default::default()
    }
}

fn temp_db_path() -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("oxide-cp-test-{}-{}.db", std::process::id(), n));
    let _ = std::fs::remove_file(&p);
    p.to_string_lossy().into_owned()
}

#[tokio::test]
async fn full_account_device_flow() {
    // Seed a server directly, then serve the API.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(
        &pool,
        NewServer {
            id: "us-nyc-1",
            public_key: &server_pub,
            endpoint: "203.0.113.7:51820",
            cidr: "10.8.0.0/24".parse().unwrap(),
            country: Some("US"),
            city: Some("New York"),
            capacity: 100,
            dns: Some("10.8.0.1"),
            obfuscation_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            pq_public_key: None,
            transport: None,
            daita: false,
        },
    )
    .await
    .unwrap();

    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });

    let cc = ControlClient::new(&format!("http://{addr}"));

    // Create an anonymous account.
    let account = cc.create_account().await.unwrap();
    assert!(is_valid_account_number(&account));

    // List servers (authenticated).
    let servers = cc.list_servers(&account).await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].id, "us-nyc-1");
    assert_eq!(servers[0].endpoint, "203.0.113.7:51820");
    assert_eq!(servers[0].public_key.to_base64(), server_pub);

    // Register a device: first free host is .2 (.1 is the server).
    let dev1 = public_from_secret(&generate_secret());
    let reg = cc
        .register_device(&account, dev1, "us-nyc-1", None)
        .await
        .unwrap();
    assert_eq!(reg.assigned_ip, "10.8.0.2/24");
    assert_eq!(reg.server.tunnel_ip, "10.8.0.1");
    assert_eq!(reg.server.public_key.to_base64(), server_pub);
    assert_eq!(reg.dns.as_deref(), Some("10.8.0.1")); // DNS handed out for leak protection
    assert_eq!(
        reg.obfuscation_key.as_deref(),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    ); // stealth key handed out

    // Re-registering the same device is idempotent (same IP).
    let reg_again = cc
        .register_device(&account, dev1, "us-nyc-1", None)
        .await
        .unwrap();
    assert_eq!(reg_again.assigned_ip, "10.8.0.2/24");

    // A second device gets the next IP.
    let dev2 = public_from_secret(&generate_secret());
    let reg2 = cc
        .register_device(&account, dev2, "us-nyc-1", None)
        .await
        .unwrap();
    assert_eq!(reg2.assigned_ip, "10.8.0.3/24");

    // The server fetches its peer list with its token: both devices present.
    let peers = cc.fetch_peers("us-nyc-1", &token).await.unwrap();
    assert_eq!(peers.len(), 2);
    let allowed: Vec<String> = peers.iter().flat_map(|p| p.allowed_ips.clone()).collect();
    assert!(allowed.contains(&"10.8.0.2/32".to_string()));
    assert!(allowed.contains(&"10.8.0.3/32".to_string()));
}

#[tokio::test]
async fn auth_is_enforced() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(
        &pool,
        NewServer {
            id: "eu-1",
            public_key: &server_pub,
            endpoint: "198.51.100.5:51820",
            cidr: "10.9.0.0/24".parse().unwrap(),
            country: Some("DE"),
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    // Unknown account can't list servers.
    assert!(cc.list_servers("0000000000000000").await.is_err());

    // Wrong server token can't fetch peers; the right one can.
    assert!(cc.fetch_peers("eu-1", "not-the-token").await.is_err());
    assert!(cc.fetch_peers("eu-1", &token).await.is_ok());
}

#[tokio::test]
async fn best_server_selection_balances_by_load_and_location() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let pk = |()| public_from_secret(&generate_secret()).to_base64();

    // Two US servers and one DE server, each with capacity 100.
    let mut tokens = std::collections::HashMap::new();
    for (id, country) in [("us-a", "US"), ("us-b", "US"), ("de-a", "DE")] {
        let t = add_server(
            &pool,
            NewServer {
                id,
                public_key: &pk(()),
                endpoint: "203.0.113.1:51820",
                cidr: "10.8.0.0/24".parse().unwrap(),
                country: Some(country),
                city: None,
                capacity: 100,
                dns: None,
                obfuscation_key: None,
                pq_public_key: None,
                transport: None,
                daita: false,
            },
        )
        .await
        .unwrap();
        tokens.insert(id, t);
    }

    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));
    let account = cc.create_account().await.unwrap();

    // Report load: us-a heavy, us-b light, de-a lightest.
    cc.heartbeat("us-a", &tokens["us-a"], &hb(50, 0, 0))
        .await
        .unwrap();
    cc.heartbeat("us-b", &tokens["us-b"], &hb(10, 0, 0))
        .await
        .unwrap();
    cc.heartbeat("de-a", &tokens["de-a"], &hb(5, 0, 0))
        .await
        .unwrap();

    // Global best = lowest load factor = de-a.
    let best = cc.best_server(&account, None, None).await.unwrap();
    assert_eq!(best.id, "de-a");
    assert_eq!(best.active_peers, 5);
    assert!(best.healthy);

    // Best in the US = us-b (10 < 50).
    let best_us = cc.best_server(&account, Some("US"), None).await.unwrap();
    assert_eq!(best_us.id, "us-b");

    // A new heartbeat shifts the balance: now us-b is heavier than us-a.
    cc.heartbeat("us-b", &tokens["us-b"], &hb(90, 0, 0))
        .await
        .unwrap();
    let best_us = cc.best_server(&account, Some("us"), None).await.unwrap(); // case-insensitive
    assert_eq!(best_us.id, "us-a");

    // No server in the requested country -> error.
    assert!(cc.best_server(&account, Some("FR"), None).await.is_err());

    // Multihop registration: the connection is exit-keyed but points at the entry relay,
    // and the entry server sees a relay route to the exit.
    let device = public_from_secret(&generate_secret());
    let mh = cc
        .register_device_multihop(&account, device, "us-a", "de-a", None)
        .await
        .unwrap();
    // Exit is de-a: its subnet is 10.9.0.0/24, so the assigned IP is in it.
    // (us-a/us-b/de-a were all created with 10.8.0.0/24 above — same subnet here.)
    assert!(mh.assigned_ip.ends_with("/24"));
    // Endpoint host is the entry (us-a) with a relay port in the 519xx range.
    let mh_ep: std::net::SocketAddr = mh.server.endpoint.parse().unwrap();
    assert!(mh_ep.port() >= 51900);
    // The entry server's relay list now contains a route (with the exit's endpoint).
    let relays = cc.fetch_relays("us-a", &tokens["us-a"]).await.unwrap();
    assert_eq!(relays.len(), 1);
    assert_eq!(relays[0].listen_port, mh_ep.port());

    // entry == exit is rejected.
    let d2 = public_from_secret(&generate_secret());
    assert!(cc
        .register_device_multihop(&account, d2, "us-a", "us-a", None)
        .await
        .is_err());

    // The enriched server list carries location + load.
    let servers = cc.list_servers(&account).await.unwrap();
    assert_eq!(servers.len(), 3);
    let de = servers.iter().find(|s| s.id == "de-a").unwrap();
    assert_eq!(de.country.as_deref(), Some("DE"));
    assert_eq!(de.capacity, 100);
}

#[tokio::test]
async fn per_ip_rate_limit_kicks_in() {
    // Serve via `serve()` so connect-info (and thus the per-IP limiter) is active.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, state).await.unwrap() });

    // Hammer account creation from one IP; within the window it must eventually be
    // rejected. ControlClient surfaces the 429 as an error carrying the status.
    let cc = ControlClient::new(&format!("http://{addr}"));
    let mut saw_limit = false;
    for _ in 0..80 {
        if let Err(e) = cc.create_account().await {
            if e.to_string().contains("429") {
                saw_limit = true;
                break;
            }
        }
    }
    assert!(
        saw_limit,
        "expected a 429 after exceeding the per-IP rate limit"
    );
}

#[tokio::test]
async fn metrics_report_counts_and_load() {
    use oxide_control_plane::render_metrics;
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    // Enable every advertised feature so the fleet adoption gauges are all 1.
    let token = add_server(
        &pool,
        NewServer {
            id: "m-1",
            public_key: &server_pub,
            endpoint: "203.0.113.9:51820",
            cidr: "10.8.0.0/24".parse().unwrap(),
            country: Some("US"),
            city: None,
            capacity: 250,
            dns: None,
            obfuscation_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            pq_public_key: Some(&pq_key()),
            transport: Some("quic"),
            daita: true,
        },
    )
    .await
    .unwrap();

    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, state).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    // Seed some state: one account + one device.
    let account = cc.create_account().await.unwrap();
    let dev = public_from_secret(&generate_secret());
    cc.register_device(&account, dev, "m-1", None)
        .await
        .unwrap();
    // A heartbeat gives the server a fresh timestamp + cumulative bandwidth + defense counters.
    cc.heartbeat(
        "m-1",
        &token,
        &oxide_common::api::HeartbeatRequest {
            active_peers: 5,
            tx_bytes: 4096,
            rx_bytes: 8192,
            daita_tx_real: 111,
            daita_tx_cover: 0,
            daita_rx_cover_dropped: 222,
            decap_probes: 333,
            obfs_decode_failures: 444,
            decoy_forwards: 55,
        },
    )
    .await
    .unwrap();

    let text = render_metrics(&pool).await.unwrap();
    assert!(text.contains("oxide_accounts_total 1"));
    assert!(text.contains("oxide_servers_total 1"));
    assert!(text.contains("oxide_devices_total 1"));
    assert!(text.contains("oxide_server_capacity{server=\"m-1\"} 250"));
    assert!(text.contains("oxide_server_active_peers{server=\"m-1\"} 5"));
    // Bandwidth counters (from the heartbeat) + health.
    assert!(text.contains("oxide_server_tx_bytes_total{server=\"m-1\"} 4096"));
    assert!(text.contains("oxide_server_rx_bytes_total{server=\"m-1\"} 8192"));
    assert!(text.contains("oxide_server_up{server=\"m-1\"} 1"));
    // Fleet feature-adoption gauges (this server runs all of them).
    assert!(text.contains("oxide_servers_stealth 1"));
    assert!(text.contains("oxide_servers_quic 1"));
    assert!(text.contains("oxide_servers_daita 1"));
    assert!(text.contains("oxide_servers_pq 1"));
    // Runtime DAITA/demux counters (from the heartbeat).
    assert!(text.contains("oxide_server_daita_tx_real_total{server=\"m-1\"} 111"));
    assert!(text.contains("oxide_server_daita_rx_cover_dropped_total{server=\"m-1\"} 222"));
    assert!(text.contains("oxide_server_decap_probes_total{server=\"m-1\"} 333"));
    assert!(text.contains("oxide_server_obfs_decode_failures_total{server=\"m-1\"} 444"));
    assert!(text.contains("oxide_server_decoy_forwards_total{server=\"m-1\"} 55"));
    // Prometheus format sanity: HELP/TYPE headers present, incl. a counter type.
    assert!(text.contains("# TYPE oxide_accounts_total gauge"));
    assert!(text.contains("# TYPE oxide_server_tx_bytes_total counter"));
    assert!(text.contains("# TYPE oxide_server_daita_tx_real_total counter"));
}

#[tokio::test]
async fn concurrent_registrations_get_distinct_ips() {
    // 2C multi-node correctness: with the in-process registration lock removed, N concurrent
    // device registrations must still each get a distinct tunnel IP — the DB-side
    // UNIQUE(server_id, tunnel_ip) constraint + insert-retry does the serialization, so this
    // holds even across separate API nodes sharing one database.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    add_server(
        &pool,
        NewServer {
            id: "us-1",
            public_key: &server_pub,
            endpoint: "203.0.113.1:51820",
            cidr: "10.8.0.0/28".parse().unwrap(), // .1 server, .2..=.14 assignable
            country: None,
            city: None,
            capacity: 100,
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });

    let base = format!("http://{addr}");
    let account = ControlClient::new(&base).create_account().await.unwrap();

    // Fire N concurrent registrations of distinct device keys through the running API.
    let n = 10usize;
    let mut handles = Vec::new();
    for _ in 0..n {
        let account = account.clone();
        let base = base.clone();
        handles.push(tokio::spawn(async move {
            let cc = ControlClient::new(&base);
            let dev = public_from_secret(&generate_secret());
            cc.register_device(&account, dev, "us-1", None)
                .await
                .map(|r| r.assigned_ip)
        }));
    }

    let mut ips = std::collections::HashSet::new();
    for h in handles {
        let ip = h
            .await
            .unwrap()
            .expect("concurrent registration should succeed");
        assert!(
            ips.insert(ip),
            "two devices were assigned the same tunnel IP"
        );
    }
    assert_eq!(
        ips.len(),
        n,
        "each concurrent device must get a distinct tunnel IP"
    );
}

#[tokio::test]
async fn transport_choice_is_distributed_to_clients() {
    // 2A-2: a server registered as quic + daita must tell the client so, in the
    // registration response — the client then builds the matching transport (not just obfs).
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    add_server(
        &pool,
        NewServer {
            id: "q-1",
            public_key: &server_pub,
            endpoint: "203.0.113.5:51820",
            cidr: "10.8.0.0/24".parse().unwrap(),
            country: None,
            city: None,
            capacity: 100,
            dns: None,
            obfuscation_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            pq_public_key: None,
            transport: Some("quic"),
            daita: true,
        },
    )
    .await
    .unwrap();

    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let account = cc.create_account().await.unwrap();
    let dev = public_from_secret(&generate_secret());
    let reg = cc
        .register_device(&account, dev, "q-1", None)
        .await
        .unwrap();
    assert_eq!(reg.transport.as_deref(), Some("quic"));
    assert!(reg.daita);
    assert!(reg.obfuscation_key.is_some()); // quic needs the shared key too

    // Re-registration (idempotent path) carries the same transport metadata.
    let reg2 = cc
        .register_device(&account, dev, "q-1", None)
        .await
        .unwrap();
    assert_eq!(reg2.transport.as_deref(), Some("quic"));
    assert!(reg2.daita);
}

#[tokio::test]
async fn admin_provisioning_endpoint() {
    use oxide_common::api::AdminAddServerRequest;

    // Admin API enabled with a token.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool).with_admin_token(Some("s3cr3t".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let server_pub = public_from_secret(&generate_secret()).to_base64();
    let req = AdminAddServerRequest {
        id: "prov-1".into(),
        public_key: server_pub.clone(),
        endpoint: "203.0.113.9:51820".into(),
        cidr: "10.8.0.0/24".into(),
        country: Some("US".into()),
        city: None,
        capacity: 50,
        dns: Some("10.8.0.1".into()),
        obfuscation_key: Some(generate_secret().to_base64()),
        pq_public_key: None,
        transport: Some("quic".into()),
        daita: true,
    };

    // Wrong token is rejected.
    assert!(cc.admin_add_server("wrong", &req).await.is_err());

    // Correct token registers the server and returns its auth token.
    let token = cc.admin_add_server("s3cr3t", &req).await.unwrap();
    assert!(!token.is_empty());

    // The server is now selectable, with the transport metadata provisioned.
    let account = cc.create_account().await.unwrap();
    let servers = cc.list_servers(&account).await.unwrap();
    let s = servers
        .iter()
        .find(|s| s.id == "prov-1")
        .expect("registered");
    assert_eq!(s.public_key.to_base64(), server_pub);
    let reg = cc
        .register_device(
            &account,
            public_from_secret(&generate_secret()),
            "prov-1",
            None,
        )
        .await
        .unwrap();
    assert_eq!(reg.transport.as_deref(), Some("quic"));
    assert!(reg.daita);
}

#[tokio::test]
async fn admin_endpoint_disabled_without_token() {
    use oxide_common::api::AdminAddServerRequest;
    // No admin token configured => the endpoint is forbidden entirely.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool); // no with_admin_token
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let req = AdminAddServerRequest {
        id: "nope".into(),
        public_key: public_from_secret(&generate_secret()).to_base64(),
        endpoint: "203.0.113.9:51820".into(),
        cidr: "10.8.0.0/24".into(),
        country: None,
        city: None,
        capacity: 0,
        dns: None,
        obfuscation_key: None,
        pq_public_key: None,
        transport: None,
        daita: false,
    };
    assert!(cc.admin_add_server("anything", &req).await.is_err());
}

#[tokio::test]
async fn unset_optional_server_fields_are_none_not_empty_string() {
    // Regression: a bare server (no country/city/dns/obfs/pq/transport) must expose those as
    // None, not Some(""). A Some("") pq_public_key made the client attempt PQ against an
    // empty key and fail to resolve — so every non-PQ server broke client connects.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    add_server(
        &pool,
        NewServer {
            id: "bare",
            public_key: &server_pub,
            endpoint: "203.0.113.1:51820",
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let account = cc.create_account().await.unwrap();
    let s = cc
        .list_servers(&account)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.id == "bare")
        .unwrap();
    assert_eq!(s.pq_public_key, None, "unset pq_public_key must be None");
    assert_eq!(s.country, None);
    assert_eq!(s.city, None);

    // And a device registers cleanly (no obfs/transport/pq handed back).
    let reg = cc
        .register_device(
            &account,
            public_from_secret(&generate_secret()),
            "bare",
            None,
        )
        .await
        .unwrap();
    assert_eq!(reg.obfuscation_key, None);
    assert_eq!(reg.transport, None);
    assert_eq!(reg.dns, None);
    assert!(!reg.daita);
}

#[tokio::test]
async fn server_token_rotation_keeps_old_token_valid_during_grace() {
    use oxide_common::api::AdminAddServerRequest;

    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool).with_admin_token(Some("adm".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let base = format!("http://{addr}");
    let cc = ControlClient::new(&base);

    // Register a server (admin), capturing its initial token.
    let old_token = cc
        .admin_add_server(
            "adm",
            &AdminAddServerRequest {
                id: "s1".into(),
                public_key: public_from_secret(&generate_secret()).to_base64(),
                endpoint: "203.0.113.1:51820".into(),
                cidr: "10.8.0.0/24".into(),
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

    // The old token authenticates a server-only call (fetch peers).
    assert!(cc.fetch_peers("s1", &old_token).await.is_ok());

    // Rotate.
    let rot = cc.admin_rotate_token("adm", "s1").await.unwrap();
    assert_ne!(rot.auth_token, old_token);
    assert!(rot.previous_valid_secs > 0);

    // Both the NEW token and the OLD token work during the grace window...
    assert!(cc.fetch_peers("s1", &rot.auth_token).await.is_ok());
    assert!(
        cc.fetch_peers("s1", &old_token).await.is_ok(),
        "the previous token must stay valid during the grace window"
    );
    // ...but an unrelated token never does.
    assert!(cc.fetch_peers("s1", "bogus").await.is_err());

    // Rotate again: the token from *two* rotations ago (old_token) is no longer the
    // "previous" one, so it stops working immediately.
    let rot2 = cc.admin_rotate_token("adm", "s1").await.unwrap();
    assert!(cc.fetch_peers("s1", &rot2.auth_token).await.is_ok());
    assert!(cc.fetch_peers("s1", &rot.auth_token).await.is_ok()); // now the "previous"
    assert!(
        cc.fetch_peers("s1", &old_token).await.is_err(),
        "a token two rotations old must be rejected"
    );

    // Rotating an unknown server is a 404.
    assert!(cc.admin_rotate_token("adm", "nope").await.is_err());
}

#[tokio::test]
async fn version_endpoint_reports_api_and_build() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let v = cc.version().await.unwrap();
    assert_eq!(v.api, oxide_common::api::API_VERSION);
    assert_eq!(v.api, "v1");
    assert!(!v.server.is_empty());
    assert!(!v.git_commit.is_empty());
    // A matching client is compatible.
    assert!(cc.is_compatible().await.unwrap());
}

#[tokio::test]
async fn admin_read_endpoints_and_byte_accounting() {
    // Two servers with different feature mixes; drive heartbeats with cumulative byte counters
    // and assert the admin fleet view + overview reflect reset-safe totals and feature adoption.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let mut tokens = std::collections::HashMap::new();
    let (pq, key) = (pq_key(), generate_secret().to_base64());
    for (id, transport, daita, pq, obfs) in [
        ("s-quic", Some("quic"), true, Some(&*pq), Some(&*key)),
        ("s-plain", None, false, None, None),
    ] {
        let pubk = public_from_secret(&generate_secret()).to_base64();
        let t = add_server(
            &pool,
            NewServer {
                id,
                public_key: &pubk,
                endpoint: "203.0.113.9:51820",
                cidr: "10.8.0.0/24".parse().unwrap(),
                country: Some("US"),
                city: None,
                capacity: 100,
                dns: None,
                obfuscation_key: obfs,
                pq_public_key: pq,
                transport,
                daita,
            },
        )
        .await
        .unwrap();
        tokens.insert(id, t);
    }

    let state = AppState::new(pool).with_admin_token(Some("adm".into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    // s-quic reports cumulative counters that grow, then reset (restart), then grow again.
    cc.heartbeat("s-quic", &tokens["s-quic"], &hb(3, 1_000, 2_000))
        .await
        .unwrap();
    cc.heartbeat("s-quic", &tokens["s-quic"], &hb(5, 5_000, 8_000))
        .await
        .unwrap(); // +4_000 tx, +6_000 rx
    cc.heartbeat(
        "s-quic",
        &tokens["s-quic"],
        &oxide_common::api::HeartbeatRequest {
            active_peers: 4,
            tx_bytes: 200,
            rx_bytes: 100,
            daita_tx_real: 9,
            daita_rx_cover_dropped: 77,
            obfs_decode_failures: 12,
            decoy_forwards: 3,
            ..Default::default()
        },
    )
    .await
    .unwrap(); // reset: +200 tx, +100 rx
               // Totals: tx = 5_000 + 200 = 5_200 ; rx = 8_000 + 100 = 8_100.

    cc.heartbeat("s-plain", &tokens["s-plain"], &hb(2, 700, 900))
        .await
        .unwrap();

    // Wrong admin token is rejected.
    assert!(cc.admin_list_servers("nope").await.is_err());

    let mut servers = cc.admin_list_servers("adm").await.unwrap();
    servers.sort_by(|a, b| a.id.cmp(&b.id));
    let quic = servers.iter().find(|s| s.id == "s-quic").unwrap();
    assert_eq!(quic.tx_bytes_total, 5_200);
    assert_eq!(quic.rx_bytes_total, 8_100);
    assert_eq!(quic.active_peers, 4);
    assert_eq!(quic.transport.as_deref(), Some("quic"));
    // Runtime DAITA + stealth-defense counters flow through the admin API (raw-latest reading).
    assert_eq!(quic.daita_tx_real, 9);
    assert_eq!(quic.daita_rx_cover_dropped, 77);
    assert_eq!(quic.obfs_decode_failures, 12);
    assert_eq!(quic.decoy_forwards, 3);
    assert!(quic.daita);
    assert!(quic.post_quantum);
    assert!(quic.stealth); // has an obfuscation key
    assert!(quic.healthy);
    assert!(quic.last_heartbeat_secs.is_some());

    let plain = servers.iter().find(|s| s.id == "s-plain").unwrap();
    assert_eq!(plain.tx_bytes_total, 700);
    assert!(!plain.stealth);
    assert!(!plain.post_quantum);
    assert_eq!(plain.transport, None);

    // Overview aggregates the fleet.
    let ov = cc.admin_overview("adm").await.unwrap();
    assert_eq!(ov.servers, 2);
    assert_eq!(ov.healthy_servers, 2);
    assert_eq!(ov.active_peers, 6); // 4 + 2
    assert_eq!(ov.tx_bytes_total, 5_900); // 5_200 + 700
    assert_eq!(ov.rx_bytes_total, 9_000); // 8_100 + 900
    assert_eq!(ov.quic_servers, 1);
    assert_eq!(ov.daita_servers, 1);
    assert_eq!(ov.pq_servers, 1);
    assert_eq!(ov.stealth_servers, 1);
}

#[tokio::test]
async fn reregistration_updates_pq_ciphertext_for_rekey() {
    // 4B: a client rotates its PQ PSK by re-registering the same device key with a fresh
    // ciphertext; the control plane must store the new ciphertext (so the server picks it up on
    // its next peer-list poll and rotates the peer's PSK), while keeping the same tunnel IP.
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_pub = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(
        &pool,
        NewServer {
            id: "pq-1",
            public_key: &server_pub,
            endpoint: "203.0.113.9:51820",
            cidr: "10.8.0.0/24".parse().unwrap(),
            country: None,
            city: None,
            capacity: 0,
            dns: None,
            obfuscation_key: None,
            pq_public_key: Some(&pq_key()),
            transport: None,
            daita: false,
        },
    )
    .await
    .unwrap();

    let state = AppState::new(pool);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));

    let account = cc.create_account().await.unwrap();
    let dev = public_from_secret(&generate_secret());

    // Register with ciphertext CT1, then re-register the same device with CT2 (a rotation).
    let r1 = cc
        .register_device(&account, dev, "pq-1", Some("Q1Q1Q1=="))
        .await
        .unwrap();
    let r2 = cc
        .register_device(&account, dev, "pq-1", Some("Q2Q2Q2=="))
        .await
        .unwrap();
    // Same tunnel IP (idempotent identity), but the server now sees the new ciphertext.
    assert_eq!(r1.assigned_ip, r2.assigned_ip);
    let peers = cc.fetch_peers("pq-1", &token).await.unwrap();
    let me = peers
        .iter()
        .find(|p| p.public_key == dev)
        .expect("device present");
    assert_eq!(
        me.pq_ciphertext.as_deref(),
        Some("Q2Q2Q2=="),
        "re-registration must store the rotated ciphertext"
    );
}

/// Serve a control plane with servers `a`, `b` and `c`, each on its own subnet.
/// Returns the client and the `(a, b, c)` server tokens.
async fn three_servers() -> (ControlClient, [String; 3]) {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let mut tokens = Vec::new();
    for (id, endpoint, cidr) in [
        ("a", "203.0.113.1:51820", "10.1.0.0/24"),
        ("b", "203.0.113.2:51820", "10.2.0.0/24"),
        ("c", "203.0.113.3:51820", "10.3.0.0/30"), // one device only
    ] {
        let public_key = public_from_secret(&generate_secret()).to_base64();
        let token = add_server(
            &pool,
            NewServer {
                id,
                public_key: &public_key,
                endpoint,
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
        tokens.push(token);
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    (
        ControlClient::new(&format!("http://{addr}")),
        tokens.try_into().unwrap(),
    )
}

#[tokio::test]
async fn device_moves_to_a_second_server_and_leaves_the_first() {
    let (cc, [token_a, token_b, _]) = three_servers().await;
    let account = cc.create_account().await.unwrap();
    let dev = public_from_secret(&generate_secret());

    // `b` already has a device on the address that `dev` has on `a`, so a copied host part
    // would collide.
    let other = public_from_secret(&generate_secret());
    cc.register_device(&account, other, "b", None)
        .await
        .unwrap();

    let on_a = cc
        .register_device(&account, dev, "a", Some("ct-for-a"))
        .await
        .unwrap();
    assert_eq!(on_a.assigned_ip, "10.1.0.2/24");

    // Same key, second server: the address, endpoint and ciphertext are all the second one's.
    let on_b = cc
        .register_device(&account, dev, "b", Some("ct-for-b"))
        .await
        .unwrap();
    assert_eq!(on_b.assigned_ip, "10.2.0.3/24");
    assert_eq!(on_b.server.endpoint, "203.0.113.2:51820");

    assert!(cc.fetch_peers("a", &token_a).await.unwrap().is_empty());
    let peers_b = cc.fetch_peers("b", &token_b).await.unwrap();
    let moved = peers_b.iter().find(|p| p.public_key == dev).unwrap();
    assert_eq!(moved.allowed_ips, ["10.2.0.3/32"]);
    assert_eq!(moved.pq_ciphertext.as_deref(), Some("ct-for-b"));

    // The device can go back, and a device of another account cannot take the key.
    let back = cc.register_device(&account, dev, "a", None).await.unwrap();
    assert_eq!(back.assigned_ip, "10.1.0.2/24");
    let thief = cc.create_account().await.unwrap();
    assert!(cc.register_device(&thief, dev, "b", None).await.is_err());
    assert_eq!(cc.fetch_peers("a", &token_a).await.unwrap().len(), 1);
}

#[tokio::test]
async fn device_moves_from_single_hop_to_multihop() {
    let (cc, [token_a, token_b, _]) = three_servers().await;
    let account = cc.create_account().await.unwrap();
    let dev = public_from_secret(&generate_secret());
    cc.register_device(&account, dev, "a", None).await.unwrap();

    // An unknown entry fails and must leave the device where it is.
    assert!(cc
        .register_device_multihop(&account, dev, "missing", "b", None)
        .await
        .is_err());
    assert_eq!(cc.fetch_peers("a", &token_a).await.unwrap().len(), 1);

    // Entry `a`, exit `b`: the peer goes to the exit and the endpoint is the entry relay.
    let reg = cc
        .register_device_multihop(&account, dev, "a", "b", None)
        .await
        .unwrap();
    assert_eq!(reg.assigned_ip, "10.2.0.2/24");
    assert!(reg.server.endpoint.starts_with("203.0.113.1:"));
    assert!(cc.fetch_peers("a", &token_a).await.unwrap().is_empty());
    assert_eq!(cc.fetch_peers("b", &token_b).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_failed_move_keeps_the_device_on_its_server() {
    let (cc, [token_a, _, token_c]) = three_servers().await;
    let account = cc.create_account().await.unwrap();
    let first = public_from_secret(&generate_secret());
    let dev = public_from_secret(&generate_secret());
    cc.register_device(&account, first, "c", None)
        .await
        .unwrap();
    cc.register_device(&account, dev, "a", None).await.unwrap();

    // `c` has no free address.
    assert!(cc.register_device(&account, dev, "c", None).await.is_err());
    assert_eq!(cc.fetch_peers("a", &token_a).await.unwrap().len(), 1);
    assert_eq!(cc.fetch_peers("c", &token_c).await.unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_moves_get_distinct_ips() {
    let (cc, [token_a, token_b, _]) = three_servers().await;
    let account = cc.create_account().await.unwrap();
    let devices: Vec<_> = (0..12)
        .map(|_| public_from_secret(&generate_secret()))
        .collect();
    for dev in &devices {
        cc.register_device(&account, *dev, "a", None).await.unwrap();
    }

    let cc = std::sync::Arc::new(cc);
    let moves: Vec<_> = devices
        .iter()
        .map(|dev| {
            let (cc, account, dev) = (cc.clone(), account.clone(), *dev);
            tokio::spawn(async move { cc.register_device(&account, dev, "b", None).await })
        })
        .collect();
    let mut ips = std::collections::HashSet::new();
    for m in moves {
        assert!(ips.insert(m.await.unwrap().unwrap().assigned_ip));
    }
    assert!(cc.fetch_peers("a", &token_a).await.unwrap().is_empty());
    assert_eq!(cc.fetch_peers("b", &token_b).await.unwrap().len(), 12);
}

/// One person must not be able to use all the addresses of a server.
#[tokio::test]
async fn an_account_has_a_maximum_number_of_devices() {
    let (cc, _) = three_servers().await;
    let account = cc.create_account().await.unwrap();
    let key = || public_from_secret(&generate_secret());

    let mut devices = Vec::new();
    let refused = loop {
        let device = key();
        match cc.register_device(&account, device, "a", None).await {
            Ok(_) => devices.push(device),
            Err(e) => break e,
        }
        assert!(devices.len() < 253, "one account used all the addresses");
    };
    assert_eq!(devices.len(), Limits::default().devices as usize);
    assert!(refused.to_string().contains("409"), "{refused}");

    // A known device can still register and move, and other accounts are not affected.
    cc.register_device(&account, devices[0], "b", None)
        .await
        .unwrap();
    let other = cc.create_account().await.unwrap();
    cc.register_device(&other, key(), "a", None).await.unwrap();

    // Another account cannot remove the device. The owner can, and then has room for a new one.
    assert_eq!(
        cc.remove_devices(&other, Some(devices[1])).await.unwrap(),
        0
    );
    assert_eq!(
        cc.remove_devices(&account, Some(devices[1])).await.unwrap(),
        1
    );
    cc.register_device(&account, key(), "a", None)
        .await
        .unwrap();
    assert_eq!(
        cc.remove_devices(&account, None).await.unwrap(),
        u64::from(Limits::default().devices)
    );

    for _ in 0..Limits::default().mesh_devices {
        cc.mesh_register(&account, key(), "192.0.2.1:51820")
            .await
            .unwrap();
    }
    let refused = cc.mesh_register(&account, key(), "192.0.2.1:51820").await;
    assert!(refused.unwrap_err().to_string().contains("409"));
}

#[tokio::test]
async fn an_idle_device_goes_away_and_a_renewed_device_stays() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_key = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(&pool, plain_server("a", &server_key, "10.1.0.0/24"))
        .await
        .unwrap();
    let url = serve_state(AppState::new(pool.clone())).await;
    let cc = ControlClient::new(&url);
    let account = cc.create_account().await.unwrap();
    let [idle, renewed] = [(); 2].map(|()| public_from_secret(&generate_secret()));
    for device in [idle, renewed] {
        cc.register_device(&account, device, "a", Some("cipher"))
            .await
            .unwrap();
        cc.mesh_register(&account, device, "192.0.2.1:51820")
            .await
            .unwrap();
    }

    let now = db::now_unix();
    assert_eq!(purge_idle_devices(&pool, now).await.unwrap(), 0);
    // Both devices were last used 31 days ago. One of them then renews.
    for table in ["devices", "mesh_devices"] {
        let old = db::Val::from(now - DEVICE_IDLE_SECS - 24 * 3600);
        pool.execute(&format!("UPDATE {table} SET last_seen = ?"), &[old])
            .await
            .unwrap();
    }
    cc.renew_device(&account, renewed).await.unwrap();
    assert_eq!(purge_idle_devices(&pool, now).await.unwrap(), 2);

    let peers = cc.fetch_peers("a", &token).await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].public_key, renewed);
    assert_eq!(peers[0].pq_ciphertext.as_deref(), Some("cipher"));
    let gone = cc.renew_device(&account, idle).await.unwrap_err();
    assert!(gone.to_string().contains("404"), "{gone}");

    // The database keeps the day of the last use, not the time.
    let seen = pool
        .scalar_i64("SELECT last_seen FROM devices", &[])
        .await
        .unwrap();
    assert_eq!(seen % (24 * 3600), 0);
}

/// A database from a version with no `last_seen`: its devices are not idle at the first start.
#[tokio::test]
async fn an_upgrade_does_not_remove_devices() {
    let path = temp_db_path();
    let pool = db::connect(&path).await.unwrap();
    for sql in [
        "INSERT INTO accounts (number, created_at) VALUES ('1', 1)",
        "INSERT INTO mesh_devices (account_number, public_key, mesh_ip, endpoint, created_at)
         VALUES ('1', 'k', '100.64.0.1', '192.0.2.1:1', 1)",
        "ALTER TABLE mesh_devices DROP COLUMN last_seen",
    ] {
        pool.execute(sql, &[]).await.unwrap();
    }
    let pool = db::connect(&path).await.unwrap();
    assert_eq!(purge_idle_devices(&pool, db::now_unix()).await.unwrap(), 0);
    let later = db::now_unix() + DEVICE_IDLE_SECS + 2 * 24 * 3600;
    assert_eq!(purge_idle_devices(&pool, later).await.unwrap(), 1);
}

/// All requests come through one proxy, as with the recommended TLS proxy.
#[tokio::test]
async fn servers_and_clients_do_not_share_one_rate_limit() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_key = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(&pool, plain_server("a", &server_key, "10.1.0.0/24"))
        .await
        .unwrap();
    let state = AppState::new(pool).with_trusted_proxies(vec!["127.0.0.1/32".parse().unwrap()]);
    let url = serve_state(state).await;
    let http = reqwest::Client::new();
    let get = |client: &'static str| {
        let request = http
            .get(format!("{url}/version"))
            .header("x-forwarded-for", format!("192.0.2.200, {client}"));
        async move { request.send().await.unwrap().status().as_u16() }
    };

    let mut last = 200;
    for _ in 0..100 {
        last = get("203.0.113.1").await;
    }
    assert_eq!(last, 429, "one client has a limit");
    assert_eq!(
        get("203.0.113.2").await,
        200,
        "another client is not affected"
    );

    // No `X-Forwarded-For`: a server on the same host. Its requests have no limit.
    let cc = ControlClient::new(&url);
    for _ in 0..100 {
        cc.fetch_peers("a", &token).await.unwrap();
    }
}

#[tokio::test]
async fn one_address_cannot_make_many_accounts() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let cc = ControlClient::new(&serve_state(AppState::new(pool)).await);
    for _ in 0..Limits::default().accounts_per_hour {
        cc.create_account().await.unwrap();
    }
    let refused = cc.create_account().await.unwrap_err();
    assert!(refused.to_string().contains("429"), "{refused}");
}

/// With more accounts, one address must still not be able to use all the addresses of a server.
#[tokio::test]
async fn one_address_cannot_make_many_devices() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let server_key = public_from_secret(&generate_secret()).to_base64();
    add_server(&pool, plain_server("a", &server_key, "10.1.0.0/24"))
        .await
        .unwrap();
    let limits = Limits {
        devices: 4,
        new_devices_per_day: 10,
        ..Limits::default()
    };
    let state = AppState::new(pool)
        .with_limits(limits)
        .with_trusted_proxies(vec!["127.0.0.1/32".parse().unwrap()]);
    let url = serve_state(state).await;
    let http = reqwest::Client::new();
    let register = |account: String, mesh: bool, public_key: PublicKey, client: &'static str| {
        let request = if mesh {
            let endpoint = "192.0.2.1:51820".into();
            http.post(format!("{url}/v1/mesh/register"))
                .json(&MeshRegisterRequest {
                    public_key,
                    endpoint,
                })
        } else {
            http.post(format!("{url}/v1/devices"))
                .json(&RegisterDeviceRequest {
                    public_key,
                    server_id: "a".into(),
                    pq_ciphertext: None,
                })
        };
        let request = request
            .bearer_auth(account)
            .header("x-forwarded-for", client);
        async move { request.send().await.unwrap().status().as_u16() }
    };
    let new_key = || public_from_secret(&generate_secret());
    let cc = ControlClient::new(&url);
    let accounts = [
        cc.create_account().await.unwrap(),
        cc.create_account().await.unwrap(),
        cc.create_account().await.unwrap(),
    ];
    let first = new_key();
    for i in 0..10 {
        let key = if i == 0 { first } else { new_key() };
        let account = accounts[i / 4].clone();
        assert_eq!(register(account, i > 7, key, "203.0.113.1").await, 200);
    }
    let last = || accounts[2].clone();
    for mesh in [false, true] {
        assert_eq!(register(last(), mesh, new_key(), "203.0.113.1").await, 429);
        assert_eq!(register(last(), mesh, new_key(), "203.0.113.2").await, 200);
    }
    // A known device can register again.
    let known = register(accounts[0].clone(), false, first, "203.0.113.1");
    assert_eq!(known.await, 200);
}

/// A caller with no correct token must not cost a database request each time. This must not stop
/// a server behind the same proxy.
#[tokio::test]
async fn the_server_api_limits_the_requests_that_fail() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let key = public_from_secret(&generate_secret()).to_base64();
    let token = add_server(&pool, plain_server("a", &key, "10.1.0.0/24"))
        .await
        .unwrap();
    let url = serve_state(AppState::new(pool)).await;
    let cc = ControlClient::new(&url);
    cc.fetch_peers("a", &token).await.unwrap();

    let http = reqwest::Client::new();
    // A heartbeat with no body gets its error before the token check, and must not make its token
    // correct.
    for i in 0..100 {
        let answer = http
            .post(format!("{url}/v1/internal/servers/a/heartbeat"))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap();
        assert!(answer.status().is_client_error());
        assert_eq!(answer.status() == 429, i >= 60, "request {i}");
    }
    let refused = cc.fetch_peers("a", "wrong").await.unwrap_err();
    assert!(refused.to_string().contains("429"), "{refused}");
    for _ in 0..100 {
        cc.fetch_peers("a", &token).await.unwrap();
    }
}

fn plain_server<'a>(id: &'a str, public_key: &'a str, cidr: &str) -> NewServer<'a> {
    NewServer {
        id,
        public_key,
        endpoint: "203.0.113.1:51820",
        cidr: cidr.parse().unwrap(),
        country: None,
        city: None,
        capacity: 0,
        dns: None,
        obfuscation_key: None,
        pq_public_key: None,
        transport: None,
        daita: false,
    }
}

async fn serve_state(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, state).await.unwrap() });
    format!("http://{addr}")
}

/// The base64 text of 1184 zero bytes, the size of a post-quantum public key.
fn pq_key() -> String {
    format!("{}=", "A".repeat(1579))
}

/// A bad server must not get into the database, because each client gets the list.
#[tokio::test]
async fn a_bad_server_is_refused() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let state = AppState::new(pool).with_admin_token(Some("admin".into()));
    let cc = ControlClient::new(&serve_state(state).await);
    let key = public_from_secret(&generate_secret()).to_base64();
    let good = AdminAddServerRequest {
        id: "ca-1".into(),
        public_key: key.clone(),
        endpoint: "[2001:db8::1]:51820".into(),
        cidr: "10.8.0.0/24".into(),
        country: None,
        city: None,
        capacity: 0,
        dns: None,
        obfuscation_key: None,
        pq_public_key: None,
        transport: None,
        daita: false,
    };
    type Change = fn(&mut AdminAddServerRequest);
    let changes: [(&str, Change); 15] = [
        ("empty id", |s| s.id = String::new()),
        ("quote in id", |s| s.id = "a\"b".into()),
        ("key", |s| s.public_key = "notakey".into()),
        ("name", |s| s.endpoint = "vpn.example.com:51820".into()),
        ("no port", |s| s.endpoint = "203.0.113.1".into()),
        ("port 0", |s| s.endpoint = "203.0.113.1:0".into()),
        ("subnet", |s| s.cidr = "10.8.0.0/31".into()),
        ("dns", |s| s.dns = Some("dns.example.com".into())),
        ("dns at the endpoint", |s| {
            s.dns = Some("2001:db8::1".into())
        }),
        ("obfuscation key", |s| s.obfuscation_key = Some("x".into())),
        ("pq key", |s| s.pq_public_key = Some("cGtwcQ==".into())),
        ("transport", |s| s.transport = Some("tls".into())),
        ("no stealth key", |s| s.transport = Some("quic".into())),
        ("DAITA with plain", |s| s.daita = true),
        ("newline in city", |s| s.city = Some("a\nb".into())),
    ];
    for (what, change) in changes {
        let mut bad = good.clone();
        change(&mut bad);
        let refused = cc.admin_add_server("admin", &bad).await;
        let refused = refused.expect_err(what).to_string();
        assert!(refused.contains("400"), "{what}: {refused}");
    }
    cc.admin_add_server("admin", &good).await.unwrap();
}

/// An operator must know about old rows that a client cannot use, and about a missing resolver.
#[tokio::test]
async fn the_control_plane_warns_about_old_servers() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let key = public_from_secret(&generate_secret()).to_base64();
    for id in ["bad-dns", "good", "name", "no-dns"] {
        let mut server = plain_server(id, &key, "10.1.0.0/24");
        server.dns = (id != "no-dns").then_some("10.1.0.1");
        add_server(&pool, server).await.unwrap();
    }
    for sql in [
        "UPDATE servers SET dns = 'resolver.example' WHERE id = 'bad-dns'",
        "UPDATE servers SET endpoint = 'vpn.example:51820' WHERE id = 'name'",
    ] {
        pool.execute(sql, &[]).await.unwrap();
    }
    let warnings = check_servers(&pool).await.unwrap();
    let expected = [
        ("bad-dns", "bad dns resolver.example"),
        ("name", "bad endpoint vpn.example:51820"),
        ("no-dns", "Run a DNS resolver"),
    ];
    assert_eq!(warnings.len(), expected.len(), "{warnings:?}");
    for ((id, problem), (expected_id, text)) in warnings.iter().zip(expected) {
        assert_eq!(id, expected_id);
        assert!(problem.contains(text), "{problem}");
    }
}

/// A bad row from an older version must not stop the clients of the other servers.
#[tokio::test]
async fn a_bad_row_does_not_hide_the_other_servers() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let key = public_from_secret(&generate_secret()).to_base64();
    for id in ["bad", "good"] {
        add_server(&pool, plain_server(id, &key, "10.1.0.0/24"))
            .await
            .unwrap();
    }
    pool.execute(
        "UPDATE servers SET public_key = 'notakey' WHERE id = 'bad'",
        &[],
    )
    .await
    .unwrap();
    let cc = ControlClient::new(&serve_state(AppState::new(pool)).await);
    let account = cc.create_account().await.unwrap();
    let servers = cc.list_servers(&account).await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].id, "good");
}

/// The device of the caller must not count against the server that it is on. Else one user alone
/// moves from the near server to the far one at the next connection.
#[tokio::test]
async fn the_own_device_is_not_load() {
    let pool = db::connect(&temp_db_path()).await.unwrap();
    let mut tokens = std::collections::HashMap::new();
    for (id, cidr) in [("near", "10.8.0.0/24"), ("far", "10.9.0.0/24")] {
        let public_key = public_from_secret(&generate_secret()).to_base64();
        let token = add_server(
            &pool,
            NewServer {
                id,
                public_key: &public_key,
                endpoint: "203.0.113.1:51820",
                cidr: cidr.parse().unwrap(),
                country: None,
                city: None,
                capacity: 100,
                dns: None,
                obfuscation_key: None,
                pq_public_key: None,
                transport: None,
                daita: false,
            },
        )
        .await
        .unwrap();
        tokens.insert(id, token);
    }
    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    let cc = ControlClient::new(&format!("http://{addr}"));
    let account = cc.create_account().await.unwrap();

    let device = public_from_secret(&generate_secret());
    cc.register_device(&account, device, "near", None)
        .await
        .unwrap();
    cc.heartbeat("near", &tokens["near"], &hb(1, 0, 0))
        .await
        .unwrap();
    cc.heartbeat("far", &tokens["far"], &hb(0, 0, 0))
        .await
        .unwrap();

    let load = |servers: Vec<oxide_common::api::ServerInfo>| -> Vec<(String, u32)> {
        servers
            .into_iter()
            .map(|s| (s.id, s.active_peers))
            .collect()
    };
    let own = cc.list_servers_for_device(&account, &device).await.unwrap();
    assert_eq!(load(own), [("far".into(), 0), ("near".into(), 0)]);

    // The peer still counts for all others, also for a caller that names a device of another
    // account.
    let other = cc.create_account().await.unwrap();
    let theirs = cc.list_servers_for_device(&other, &device).await.unwrap();
    assert_eq!(load(theirs), [("far".into(), 0), ("near".into(), 1)]);
    let plain = cc.list_servers(&account).await.unwrap();
    assert_eq!(load(plain), [("far".into(), 0), ("near".into(), 1)]);
}
