//! The supervisor loop against a real in-process control plane and a scripted host, so no root
//! is necessary. `tests/live.rs` covers the real host operations.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use tokio::net::TcpListener;
use tokio::sync::watch;

use oxide_control_plane::{add_server, db, serve, AppState, NewServer};

use super::*;

/// What the scripted tunnel does on one attempt.
enum Step {
    /// The setup fails.
    Fail,
    /// The link was up and is lost.
    LoseLink,
    /// The tunnel runs until the caller stops it.
    Run,
    /// The user asks for a new identity while the tunnel runs.
    NewIdentity,
}

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Arm(Vec<PermittedEndpoint>),
    Tunnel {
        server: SocketAddr,
        kill_switch: Option<Vec<SocketAddr>>,
    },
}

struct ScriptedHost {
    steps: Mutex<VecDeque<Step>>,
    calls: Mutex<Vec<Call>>,
    /// Set to stop the supervisor when the `Run` step starts.
    stop: watch::Sender<bool>,
    identity: watch::Sender<u64>,
}

impl ScriptedHost {
    fn new(steps: impl Into<VecDeque<Step>>) -> (Self, watch::Receiver<bool>) {
        let (stop, stop_rx) = watch::channel(false);
        let host = ScriptedHost {
            steps: Mutex::new(steps.into()),
            calls: Mutex::default(),
            stop,
            identity: watch::Sender::new(0),
        };
        (host, stop_rx)
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn servers(&self) -> Vec<SocketAddr> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Tunnel { server, .. } => Some(server),
                Call::Arm(_) => None,
            })
            .collect()
    }
}

impl Host for ScriptedHost {
    async fn recover(&self) {}

    fn arm(&self, endpoints: &[PermittedEndpoint]) -> std::io::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Arm(endpoints.to_vec()));
        Ok(())
    }

    async fn run_tunnel<Stop, Ready>(
        &self,
        _iface: &InterfaceConfig,
        peers: Vec<PeerParams>,
        kill_switch: Option<&[SocketAddr]>,
        _policy: ReconnectPolicy,
        stop: Stop,
        _on_ready: Ready,
    ) -> Result<TunnelOutcome>
    where
        Stop: Future<Output = ()>,
        Ready: FnOnce(EngineHandle<TunDevice>),
    {
        self.calls.lock().unwrap().push(Call::Tunnel {
            server: peers[0].endpoint.unwrap(),
            kill_switch: kill_switch.map(<[_]>::to_vec),
        });
        let step = self.steps.lock().unwrap().pop_front();
        match step.expect("more tunnel attempts than the script has") {
            Step::Fail => anyhow::bail!("scripted setup failure"),
            Step::LoseLink => Ok(TunnelOutcome::LinkDead { was_up: true }),
            Step::Run => {
                let _ = self.stop.send(true);
                stop.await;
                Ok(TunnelOutcome::Disconnected)
            }
            Step::NewIdentity => {
                self.identity.send_modify(|v| *v += 1);
                stop.await;
                Ok(TunnelOutcome::Disconnected)
            }
        }
    }
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("oxide-sup-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        TestDir(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SERVER_A: &str = "203.0.113.1:51820";
const SERVER_B: &str = "203.0.113.2:51820";

/// A control plane with servers `a` and `b`, and a request for an automatic server.
/// Returns the request, the control-plane address and the tokens of `a` and `b`.
async fn control_plane(dir: &TestDir) -> (ConnectRequest, SocketAddr, [String; 2]) {
    control_plane_with(dir, [SERVER_A, SERVER_B]).await
}

async fn control_plane_with(
    dir: &TestDir,
    endpoints: [&str; 2],
) -> (ConnectRequest, SocketAddr, [String; 2]) {
    let pool = db::connect(&dir.0.join("cp.db").to_string_lossy())
        .await
        .unwrap();
    let mut tokens = Vec::new();
    for (id, endpoint, cidr) in [
        ("a", endpoints[0], "10.1.0.0/24"),
        ("b", endpoints[1], "10.2.0.0/24"),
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
        tokens.push(add_server(&pool, server).await.unwrap());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { serve(listener, AppState::new(pool)).await.unwrap() });
    let url = format!("http://{addr}");
    let account = ControlClient::new(&url).create_account().await.unwrap();
    (request(url, account, dir), addr, tokens.try_into().unwrap())
}

fn request(control_plane: String, account: String, dir: &TestDir) -> ConnectRequest {
    ConnectRequest {
        control_plane,
        control_plane_addrs: Vec::new(),
        account,
        server: None,
        exit: None,
        entry: None,
        country: None,
        city: None,
        key_file: dir.0.join("device.key"),
        mtu: None,
        keep_system_dns: false,
        exclude: Vec::new(),
        measure_delay: false, // no packets to SERVER_A or SERVER_B
        rekey_interval: None,
    }
}

fn fast() -> ReconnectPolicy {
    ReconnectPolicy {
        backoff_min: Duration::ZERO,
        backoff_max: Duration::ZERO,
        ..Default::default()
    }
}

async fn run(
    host: &ScriptedHost,
    req: ConnectRequest,
    kill_switch: bool,
    policy: ReconnectPolicy,
    stop: watch::Receiver<bool>,
) -> Result<()> {
    let session = supervise(
        host,
        req,
        kill_switch,
        policy,
        stop,
        host.identity.subscribe(),
        |_| {},
        |_| {},
    );
    tokio::time::timeout(Duration::from_secs(20), session)
        .await
        .expect("the supervisor did not stop")
}

#[tokio::test]
async fn kill_switch_is_active_before_the_first_tunnel_and_across_a_failover() {
    let dir = TestDir::new("failover");
    let (req, cp, [token_a, token_b]) = control_plane(&dir).await;
    let (host, stop) = ScriptedHost::new([Step::LoseLink, Step::Run]);
    let url = req.control_plane.clone();
    run(&host, req, true, fast(), stop).await.unwrap();

    // Between tunnels only the control plane is permitted. Each tunnel gets the control-plane
    // address, so it can permit it together with the new server.
    let only_control_plane = Call::Arm(vec![PermittedEndpoint::tcp(cp)]);
    let calls = host.calls();
    assert_eq!(calls[0], only_control_plane);
    let servers = host.servers();
    assert_eq!(servers.len(), 2);
    assert_ne!(servers[0], servers[1], "the lost server was selected again");
    for (i, call) in calls.iter().enumerate() {
        if let Call::Tunnel { kill_switch, .. } = call {
            assert_eq!(calls[i - 1], only_control_plane);
            assert_eq!(kill_switch.as_deref(), Some(&[cp][..]));
        }
    }

    // The control plane moved the device to the second server.
    let cc = ControlClient::new(&url);
    let on_a = cc.fetch_peers("a", &token_a).await.unwrap().len();
    let on_b = cc.fetch_peers("b", &token_b).await.unwrap().len();
    let expected = if servers[1] == SERVER_B.parse().unwrap() {
        (0, 1)
    } else {
        (1, 0)
    };
    assert_eq!((on_a, on_b), expected);
}

#[tokio::test]
async fn a_tunnel_error_does_not_stop_the_supervisor() {
    let dir = TestDir::new("error");
    let (req, _, _) = control_plane(&dir).await;
    let (host, stop) = ScriptedHost::new([Step::Fail, Step::Fail, Step::Run]);
    run(&host, req, false, fast(), stop).await.unwrap();
    let servers = host.servers();
    assert_eq!(servers.len(), 3);
    // A local fault says nothing about the server, so the supervisor does not avoid it.
    assert!(servers.iter().all(|s| *s == servers[0]));
    // Without the option, the kill switch is never touched.
    assert_eq!(host.calls().len(), 3);
}

#[tokio::test]
async fn control_plane_name_is_resolved_before_the_kill_switch_blocks_dns() {
    let dir = TestDir::new("dns");
    let (mut req, cp, _) = control_plane(&dir).await;
    req.control_plane = format!("http://localhost:{}", cp.port());
    let (host, stop) = ScriptedHost::new([Step::Run]);
    run(&host, req, true, fast(), stop).await.unwrap();
    let Call::Arm(permitted) = &host.calls()[0] else {
        panic!("the kill switch was not the first action")
    };
    assert!(permitted.contains(&PermittedEndpoint::tcp(cp)));
}

#[tokio::test]
async fn a_silent_control_plane_does_not_hold_the_supervisor() {
    let dir = TestDir::new("silent");
    // The kernel accepts connections for this listener, but nothing ever answers.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let req = request(format!("http://{addr}"), "0".into(), &dir);
    let policy = ReconnectPolicy {
        connect_timeout: Duration::from_millis(100),
        ..fast()
    };
    let (host, stop) = ScriptedHost::new([]);
    let stopper = async {
        // Two connections prove that the first request ended and a second attempt started.
        let _first = listener.accept().await.unwrap();
        let _second = listener.accept().await.unwrap();
        host.stop.send(true).unwrap();
        Instant::now()
    };
    let (result, stopped_at) = tokio::join!(run(&host, req, true, policy, stop), stopper);
    result.unwrap();
    assert!(stopped_at.elapsed() < Duration::from_secs(1));
    assert!(host.servers().is_empty());
}

#[tokio::test]
async fn delay_breaks_a_tie_between_servers_with_equal_load() {
    let dir = TestDir::new("tie");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let near = listener.local_addr().unwrap().to_string();
    // The probe to the first server fails: TCP cannot connect to the broadcast address.
    let (mut req, _, _) = control_plane_with(&dir, ["255.255.255.255:9", &near]).await;
    req.measure_delay = true;
    let resolved = resolve_connection(&req).await.unwrap();
    assert_eq!(resolved.server_id.as_deref(), Some("b"));

    // Without a measurement the choice is the first id.
    let dir = TestDir::new("tie-first");
    let (req, _, _) = control_plane(&dir).await;
    let resolved = resolve_connection(&req).await.unwrap();
    assert_eq!(resolved.server_id.as_deref(), Some("a"));
}

/// The old device must not hold an address and one of the devices of the account.
#[tokio::test]
async fn a_new_identity_removes_the_old_device() {
    let dir = TestDir::new("identity");
    let (req, _, tokens) = control_plane(&dir).await;
    let (host, stop) = ScriptedHost::new([Step::NewIdentity, Step::NewIdentity, Step::Run]);
    let cc = ControlClient::new(&req.control_plane);
    let key_file = req.key_file.clone();
    run(&host, req, false, fast(), stop).await.unwrap();

    let mut devices = cc.fetch_peers("a", &tokens[0]).await.unwrap();
    devices.extend(cc.fetch_peers("b", &tokens[1]).await.unwrap());
    let current = keys::public_from_secret(&load_or_create_key(&key_file).unwrap());
    let devices: Vec<_> = devices.into_iter().map(|p| p.public_key).collect();
    assert_eq!(devices, [current]);
}

#[tokio::test]
async fn a_connected_client_renews_its_device() {
    let dir = TestDir::new("renew");
    let (req, _, _) = control_plane(&dir).await;
    let cc = ControlClient::new(&req.control_plane);
    let device = keys::public_from_secret(&keys::generate_secret());
    cc.register_device(&req.account, device, "a", None)
        .await
        .unwrap();
    let pool = db::connect(&dir.0.join("cp.db").to_string_lossy())
        .await
        .unwrap();
    pool.execute("UPDATE devices SET last_seen = 1", &[])
        .await
        .unwrap();
    let renew = keep_registered(
        &req.control_plane,
        &[],
        &req.account,
        device,
        Duration::from_millis(20),
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), renew).await;
    let seen = pool.scalar_i64("SELECT last_seen FROM devices", &[]).await;
    assert!(seen.unwrap() > 1, "the client did not renew");
}

/// An older control plane accepted values that a client cannot use.
#[tokio::test]
async fn a_server_with_a_bad_value_is_avoided() {
    for change in ["dns = 'resolver.example'", "endpoint = 'vpn.example:51820'"] {
        let dir = TestDir::new("bad-server");
        let (req, _, _) = control_plane(&dir).await;
        let pool = db::connect(&dir.0.join("cp.db").to_string_lossy())
            .await
            .unwrap();
        // Without the change, the first choice is `a`.
        let sql = format!("UPDATE servers SET {change} WHERE id = 'a'");
        pool.execute(&sql, &[]).await.unwrap();
        let (host, stop) = ScriptedHost::new([Step::Run]);
        run(&host, req, false, fast(), stop).await.unwrap();
        assert_eq!(host.servers(), [SERVER_B.parse().unwrap()], "{change}");
    }
}

/// Three servers: exit `x`, and `a` and `b` as possible entries. The relay port shows the entry.
#[tokio::test]
async fn multihop_avoids_an_entry_that_failed() {
    let dir = TestDir::new("entry");
    let (mut req, _, _) = control_plane(&dir).await;
    let pool = db::connect(&dir.0.join("cp.db").to_string_lossy())
        .await
        .unwrap();
    let public_key = keys::public_from_secret(&keys::generate_secret()).to_base64();
    let exit = NewServer {
        id: "x",
        public_key: &public_key,
        endpoint: "203.0.113.9:51820",
        cidr: "10.9.0.0/24".parse().unwrap(),
        country: None,
        city: None,
        capacity: 0,
        dns: None,
        obfuscation_key: None,
        pq_public_key: None,
        transport: None,
        daita: false,
    };
    add_server(&pool, exit).await.unwrap();
    req.exit = Some("x".into());

    // Both entries fail in turn. With no other entry, the client uses a failed one again.
    let (host, stop) = ScriptedHost::new([Step::LoseLink, Step::LoseLink, Step::Run]);
    run(&host, req.clone(), false, fast(), stop).await.unwrap();
    let entries: Vec<_> = host.servers().iter().map(|a| a.ip().to_string()).collect();
    assert_eq!(entries, ["203.0.113.1", "203.0.113.2", "203.0.113.1"]);

    // The location applies to the entry.
    pool.execute("UPDATE servers SET country = 'CA' WHERE id = 'b'", &[])
        .await
        .unwrap();
    req.country = Some("CA".into());
    let (host, stop) = ScriptedHost::new([Step::Run]);
    run(&host, req, false, fast(), stop).await.unwrap();
    assert_eq!(host.servers()[0].ip().to_string(), "203.0.113.2");
}
