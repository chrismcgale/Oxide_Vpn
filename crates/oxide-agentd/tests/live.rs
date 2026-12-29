//! The real `oxide-agentd` in private network and mount namespaces.
//!
//! ```text
//! unshare -Urnm cargo test -p oxide-agentd --test live -- --ignored --test-threads=1
//! ```
#![cfg(target_os = "linux")]

#[path = "../../client-core/tests/common/private_dns.rs"]
mod private_dns;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use oxide_common::agent::{AgentRequest, AgentResponse, ConnPhase, TunnelStatus};
use oxide_common::keys;
use oxide_control_client::ControlClient;
use oxide_control_plane::{add_server, db, serve, AppState, NewServer};

/// Kills the agent also if the test fails. There is no cleanup, so this is also a crash.
struct Agent(Child);

impl Agent {
    fn start(dir: &Path, args: &[&str]) -> (Self, PathBuf) {
        let socket = dir.join("agent.sock");
        let _ = std::fs::remove_file(&socket);
        let agent = Command::new(env!("CARGO_BIN_EXE_oxide-agentd"))
            .arg("--socket")
            .arg(&socket)
            .arg("--key-file")
            .arg(dir.join("device.key"))
            .args(args)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        while !socket.exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        (Agent(agent), socket)
    }
}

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

/// A default route with no host behind it.
fn underlay() {
    let links = Command::new("ip").args(["-o", "link"]).output().unwrap();
    for link in String::from_utf8_lossy(&links.stdout).lines() {
        let name = link.split([':', '@']).nth(1).unwrap().trim();
        assert!(
            ["lo", "veth0", "veth1"].contains(&name),
            "found {name}: run this test in a new network namespace (see the top of the file)"
        );
    }
    let setup = "ip link set lo up
        if ip link show veth0 >/dev/null 2>&1; then ip link del veth0; fi
        ip link add veth0 type veth peer name veth1
        ip addr add 192.0.2.2/24 dev veth0
        ip link set veth0 up; ip link set veth1 up
        ip route add default via 192.0.2.1";
    let status = Command::new("sh").args(["-ec", setup]).status().unwrap();
    assert!(status.success());
}

/// A control plane with two servers that do not answer. Returns its port and an account.
async fn control_plane(dir: &Path) -> (u16, String) {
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
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    let account = ControlClient::new(&format!("http://127.0.0.1:{port}"))
        .create_account()
        .await
        .unwrap();
    (port, account)
}

fn connect(socket: &Path, control_plane: &str, account: &str, kill_switch: bool) {
    let request = AgentRequest::Connect {
        control_plane: control_plane.into(),
        account: account.into(),
        server: None,
        exit: None,
        country: None,
        kill_switch,
    };
    let answer = ask(socket, &request);
    assert!(matches!(answer, AgentResponse::Ok), "{answer:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes routes; run in a private network namespace"]
async fn a_new_identity_gets_the_interface_again() {
    underlay();
    let dir = std::env::temp_dir().join(format!("oxide-agent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (port, account) = control_plane(&dir).await;
    let (_agent, socket) = Agent::start(&dir, &["--keep-system-dns"]);
    connect(
        &socket,
        &format!("http://127.0.0.1:{port}"),
        &account,
        false,
    );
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

/// The agent stops with no cleanup, so `resolv.conf` has the address of the tunnel DNS. The next
/// agent must find a control plane that has a name.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes routes and /etc; run in private network and mount namespaces"]
async fn a_crash_of_the_agent_does_not_stop_the_lookup_of_the_control_plane() {
    underlay();
    let dir = std::env::temp_dir().join("oxide-agent-dns");
    private_dns::start(&dir);
    let (port, account) = control_plane(&dir).await;
    let url = format!("http://{}:{port}", private_dns::NAME);

    let (agent, socket) = Agent::start(&dir, &[]);
    connect(&socket, &url, &account, false);
    wait_for_engine(&socket);
    let resolv_conf = || std::fs::read_to_string(private_dns::RESOLV_CONF).unwrap();
    let end = Instant::now() + Duration::from_secs(8);
    while !resolv_conf().contains("nameserver 10.8.") {
        assert!(Instant::now() < end, "no tunnel DNS");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(agent);

    // With the kill switch, the agent itself finds the control plane before it answers.
    let (_agent, socket) = Agent::start(&dir, &[]);
    connect(&socket, &url, &account, true);
    wait_for_engine(&socket);
}
