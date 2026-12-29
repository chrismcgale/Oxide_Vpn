//! Postgres backend verification. The same account/device flow as `api.rs`, but driven
//! against a live Postgres instead of SQLite — this is what proves the dialect layer
//! (placeholders, BIGINT types, BIGSERIAL, schema DDL) actually works on Postgres.
//!
//! It needs a server, so it is `ignored` by default. CI runs it. Run it locally with:
//!   OXIDE_TEST_PG_URL='postgres:///oxide_cp?host=/run/postgresql' \
//!     cargo test -p oxide-control-plane --test postgres -- --ignored
//!
//! Uses a unique server id per run, so it's safe to re-run against a shared dev database.

use std::sync::atomic::{AtomicU32, Ordering};

use oxide_common::account::is_valid_account_number;
use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_control_client::ControlClient;
use oxide_control_plane::{
    add_server, app, check_servers, db, purge_idle_devices, render_metrics, AppState, Limits,
    NewServer, DEVICE_IDLE_SECS,
};

#[tokio::test]
#[ignore = "needs a Postgres server in OXIDE_TEST_PG_URL"]
async fn full_flow_on_postgres() {
    let url = std::env::var("OXIDE_TEST_PG_URL").expect("set OXIDE_TEST_PG_URL");

    static N: AtomicU32 = AtomicU32::new(0);
    let uniq = format!(
        "{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    );
    let server_id = format!("pg-test-{uniq}");

    // connect() detects the postgres:// URL and applies the Postgres schema.
    let pool = db::connect(&url).await.expect("connect to postgres");

    let server_pub = public_from_secret(&generate_secret()).to_base64();
    add_server(
        &pool,
        NewServer {
            id: &server_id,
            public_key: &server_pub,
            endpoint: "203.0.113.9:51820",
            cidr: "10.9.0.0/24".parse().unwrap(),
            country: Some("US"),
            city: Some("Chicago"),
            capacity: 50,
            dns: Some("10.9.0.1"),
            obfuscation_key: Some("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="),
            pq_public_key: None,
            transport: None,
            daita: false,
        },
    )
    .await
    .expect("add_server on postgres");
    let warnings = check_servers(&pool).await.unwrap();
    assert!(warnings.iter().all(|(id, _)| id != &server_id));

    let state = AppState::new(pool.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });

    let cc = ControlClient::new(&format!("http://{addr}"));

    // Account (INSERT + unique-violation retry path) and auth (SELECT scalar).
    let account = cc.create_account().await.unwrap();
    assert!(is_valid_account_number(&account));

    // Our server is present (SELECT of the SERVER_COLUMNS row, BIGINT capacity/active_peers).
    let servers = cc.list_servers(&account).await.unwrap();
    let ours = servers
        .iter()
        .find(|s| s.id == server_id)
        .expect("our server listed");
    assert_eq!(ours.endpoint, "203.0.113.9:51820");
    assert_eq!(ours.capacity, 50);
    assert!(ours.healthy); // never heartbeated -> healthy

    // Register a device: first free host in this server's subnet is .2 (.1 is the server).
    let dev = public_from_secret(&generate_secret());
    let reg = cc
        .register_device(&account, dev, &server_id, None)
        .await
        .unwrap();
    assert_eq!(reg.assigned_ip, "10.9.0.2/24");
    assert_eq!(reg.server.tunnel_ip, "10.9.0.1");
    assert_eq!(
        reg.obfuscation_key.as_deref(),
        Some("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=")
    );

    // Idempotent re-registration returns the same IP (device-exists SELECT path).
    let reg2 = cc
        .register_device(&account, dev, &server_id, None)
        .await
        .unwrap();
    assert_eq!(reg2.assigned_ip, "10.9.0.2/24");

    // Metrics (COUNT scalars + per-server rows) render against Postgres too.
    let metrics = render_metrics(&pool).await.unwrap();
    assert!(metrics.contains("oxide_accounts_total"));
    assert!(metrics.contains(&format!(
        "oxide_server_capacity{{server=\"{server_id}\"}} 50"
    )));
    // Phase-1 enrichment renders on Postgres: per-server byte counter, up gauge, and the
    // stealth adoption gauge (this server has an obfuscation key; never heartbeated → up=1).
    assert!(metrics.contains(&format!(
        "oxide_server_tx_bytes_total{{server=\"{server_id}\"}} 0"
    )));
    assert!(metrics.contains(&format!("oxide_server_up{{server=\"{server_id}\"}} 1")));
    // Fleet adoption gauges render (exact count isn't asserted here — the shared PG database
    // may hold servers from other test runs; the fresh-SQLite test pins the values).
    assert!(metrics.contains("# TYPE oxide_servers_stealth gauge"));
    assert!(metrics.contains("# TYPE oxide_server_tx_bytes_total counter"));

    // 2C multi-node correctness against live Postgres: with no cross-node lock, N concurrent
    // registrations must each get a distinct IP — the UNIQUE(server_id, tunnel_ip) index +
    // insert-retry is what a real multi-node deployment relies on. Uses a second, small-subnet
    // server. (Folded into this one test so a single schema init runs on the shared DB.)
    let conc_server = format!("{server_id}-conc");
    let conc_pub = public_from_secret(&generate_secret()).to_base64();
    add_server(
        &pool,
        NewServer {
            id: &conc_server,
            public_key: &conc_pub,
            endpoint: "203.0.113.1:51820",
            cidr: "10.20.0.0/28".parse().unwrap(), // .2..=.14 assignable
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
    .expect("add_server (concurrency)");

    let n = 10usize;
    let mut handles = Vec::new();
    for _ in 0..n {
        let (account, base, sid) = (
            account.clone(),
            format!("http://{addr}"),
            conc_server.clone(),
        );
        handles.push(tokio::spawn(async move {
            let cc = ControlClient::new(&base);
            let dev = public_from_secret(&generate_secret());
            cc.register_device(&account, dev, &sid, None)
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
        assert!(ips.insert(ip), "two devices got the same IP on postgres");
    }
    assert_eq!(
        ips.len(),
        n,
        "each concurrent device must get a distinct IP"
    );

    // A device key that moves to a second server gets an address there and leaves the first.
    let moved = cc
        .register_device(&account, dev, &conc_server, None)
        .await
        .expect("move to a second server");
    assert!(moved.assigned_ip.starts_with("10.20.0."));
    assert!(ips.insert(moved.assigned_ip), "the move reused an address");

    // The limit of devices, the renewal, the removal of idle devices, and the removal by the user.
    let (idle, renewed) = (dev, public_from_secret(&generate_secret()));
    cc.register_device(&account, renewed, &server_id, None)
        .await
        .unwrap();
    let mut refused = None;
    for _ in 0..Limits::default().devices {
        let key = public_from_secret(&generate_secret());
        let result = cc.register_device(&account, key, &server_id, None).await;
        if let Err(e) = result {
            refused = Some(e.to_string());
            break;
        }
    }
    assert!(refused.expect("no limit of devices").contains("409"));
    let old = db::now_unix() - DEVICE_IDLE_SECS - 2 * 24 * 3600;
    for device in [idle, renewed] {
        pool.execute(
            "UPDATE devices SET last_seen = ? WHERE public_key = ?",
            &[old.into(), device.to_base64().into()],
        )
        .await
        .unwrap();
    }
    cc.renew_device(&account, renewed).await.unwrap();
    assert!(purge_idle_devices(&pool, db::now_unix()).await.unwrap() >= 1);
    assert!(cc.renew_device(&account, idle).await.is_err());
    cc.mesh_register(&account, renewed, "192.0.2.1:51820")
        .await
        .unwrap();
    let removed = cc.remove_devices(&account, Some(renewed)).await.unwrap();
    assert_eq!(removed, 2, "the VPN device and the mesh device");
    assert!(cc.remove_devices(&account, None).await.unwrap() > 0);
}
