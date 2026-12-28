//! The real `oxide-agentd` in a private network namespace: a reconnect must get the interface.
//!
//! ```text
//! unshare -Urn cargo test -p oxide-agentd --test live -- --ignored
//! ```
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use oxide_common::agent::{AgentRequest, AgentResponse, ConnPhase, TunnelStatus};
use oxide_common::keys;
use oxide_control_client::ControlClient;
use oxide_control_plane::{add_server, db, serve, AppState, NewServer};

/// Kills the agent also if the test fails.
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ask(socket: &Path, request: &AgentRequest) -> AgentResponse {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(request.to_line().as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

fn status(socket: &Path) -> TunnelStatus {
    match ask(socket, &AgentRequest::Status) {
        AgentResponse::Status(s) => s,
        other => panic!("{other:?}"),
    }
}

/// Wait until the engine sends packets on the assigned address, which needs the interface.
fn wait_for_engine(socket: &Path) -> String {
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        let s = status(socket);
        assert_ne!(s.phase, ConnPhase::Reconnecting, "the setup failed: {s:?}");
        if let Some(ip) = s.assigned_ip {
            let shown = Command::new("ip")
                .args(["-o", "addr", "show", "dev", "oxide0"])
                .output()
                .unwrap();
            if String::from_utf8_lossy(&shown.stdout).contains(&ip) {
                return ip;
            }
        }
        assert!(Instant::now() < end, "no tunnel interface");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes routes; run in a private network namespace"]
async fn a_new_identity_gets_the_interface_again() {
    let links = Command::new("ip").args(["-o", "link"]).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&links.stdout).lines().count(),
        1,
        "run this test in a new network namespace (see the top of the file)"
    );
    let setup = "ip link set lo up
        ip link add veth0 type veth peer name veth1
        ip addr add 192.0.2.2/24 dev veth0
        ip link set veth0 up; ip link set veth1 up
        ip route add default via 192.0.2.1";
    assert!(Command::new("sh")
        .args(["-ec", setup])
        .status()
        .unwrap()
        .success());

    let dir = std::env::temp_dir().join(format!("oxide-agent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&dir.join("cp.db").to_string_lossy())
        .await
        .unwrap();
    for (id, endpoint, cidr) in [
        ("a", "192.0.2.10:51820", "10.8.1.0/24"),
        ("b", "192.0.2.11:51820", "10.8.2.0/24"),
    ] {
        let public_key = keys::public_from_secret(&keys::generate_secret()).to_base64();
        let server = NewServer {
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
        };
        add_server(&pool, server).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    let account = ControlClient::new(&url).create_account().await.unwrap();

    let socket = dir.join("agent.sock");
    let _agent = Agent(
        Command::new(env!("CARGO_BIN_EXE_oxide-agentd"))
            .arg("--socket")
            .arg(&socket)
            .arg("--key-file")
            .arg(dir.join("device.key"))
            .arg("--keep-system-dns") // `/etc` is not in the private namespace
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    while !socket.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }

    let connect = AgentRequest::Connect {
        control_plane: url,
        account,
        server: None,
        exit: None,
        country: None,
        kill_switch: false,
    };
    assert!(matches!(ask(&socket, &connect), AgentResponse::Ok));
    let first = wait_for_engine(&socket);

    // Status requests during the change must not keep the old interface either.
    assert!(matches!(
        ask(&socket, &AgentRequest::NewIdentity),
        AgentResponse::Ok
    ));
    let end = Instant::now() + Duration::from_secs(8);
    while status(&socket).assigned_ip.as_ref() == Some(&first) {
        assert!(Instant::now() < end, "no new address");
        std::thread::sleep(Duration::from_millis(50));
    }
    let second = wait_for_engine(&socket);
    assert_ne!(first, second);
    std::fs::remove_dir_all(&dir).unwrap();
}
