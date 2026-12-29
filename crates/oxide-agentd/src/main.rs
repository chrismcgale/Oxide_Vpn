//! Oxide VPN privileged agent.
//!
//! Runs as root, owns the tunnel, and serves a Unix-socket control API so an
//! unprivileged UI (the TUI) can connect/disconnect and read live status. The tunnel
//! runs *embedded* (via `oxide-client-core`), so status includes real throughput.
//!
//! Protocol: newline-delimited JSON, one request → one response (see `common::agent`).

mod access;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use oxide_client_core::{
    recover_from_crash, release_kill_switch, run_supervised, ConnEvent, ConnectRequest,
    ReconnectPolicy,
};
use oxide_common::agent::{AgentRequest, AgentResponse, ConnPhase, TunnelStatus, DEFAULT_SOCKET};
use oxide_control_client::ControlClient;
use oxide_net::{shutdown_signal, TunDevice};
use oxide_wg_core::WeakEngineHandle;

#[derive(Parser)]
#[command(name = "oxide-agentd", about = "Oxide VPN privileged agent")]
struct Cli {
    /// Unix socket to listen on.
    #[arg(long, default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
    /// Group whose members can use the socket. Default: the group `oxide`, if it exists. Without
    /// a group, only root can use it. A member can send all traffic of this host to a server of
    /// their choice.
    #[arg(long)]
    socket_group: Option<String>,
    /// Where the device key is cached.
    #[arg(long, default_value = "/etc/oxide/device.key")]
    key_file: PathBuf,
    /// Do not change the DNS configuration. The DNS queries can then go around the tunnel.
    #[arg(long)]
    keep_system_dns: bool,
}

/// Metadata about the current connection, known at connect time.
struct ConnMeta {
    server_id: Option<String>,
    exit_id: Option<String>,
    assigned_ip: String,
    stealth: bool,
    post_quantum: bool,
    transport: Option<String>,
    daita: bool,
    kill_switch: bool,
    started: Instant,
}

/// The active (always-on) tunnel, if any. `meta`, `handle`, and `phase` are shared cells the
/// supervised task updates on every (re)connect, so status reflects the *current* server.
struct Active {
    meta: Arc<StdMutex<Option<ConnMeta>>>,
    /// Lifecycle phase, updated from the supervisor's `ConnEvent` stream.
    phase: Arc<StdMutex<ConnPhase>>,
    /// Weak, because a strong handle keeps the TUN device open and stops each reconnect.
    handle: Arc<StdMutex<Option<WeakEngineHandle<TunDevice>>>>,
    stop: watch::Sender<bool>,
    /// New-identity generation counter; bumping it makes the supervisor rotate the device
    /// key and reconnect to a different exit.
    new_id: watch::Sender<u64>,
    task: JoinHandle<Result<()>>,
    /// The control plane of this session and its addresses (empty without the kill switch).
    control_plane: String,
    control_plane_addrs: Vec<SocketAddr>,
}

#[derive(Default)]
struct Agent {
    active: Option<Active>,
}

type State = Arc<Mutex<Agent>>;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();

    let group = access::socket_group(cli.socket_group.as_deref())?;
    let listener = access::bind(&cli.socket, group)?;
    info!(socket = %cli.socket.display(), "agent listening");

    let state: State = Arc::new(Mutex::new(Agent::default()));
    let cli = Arc::new(cli);

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let (stream, _addr) = tokio::select! {
            r = listener.accept() => r?,
            // A stop of the service is a deliberate disconnect: restore routes and DNS, and
            // remove the kill switch.
            _ = &mut shutdown => return disconnect(&state).await,
        };
        match access::permitted(&stream, group) {
            Ok(true) => {}
            Ok(false) => {
                warn!(peer = ?stream.peer_cred(), "refused a user that is not in the socket group");
                continue;
            }
            Err(e) => {
                warn!(error = %e, "refused a connection with no credentials");
                continue;
            }
        }
        let state = state.clone();
        let cli = cli.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, state, cli).await {
                warn!(error = %e, "connection ended");
            }
        });
    }
}

async fn handle_conn(stream: UnixStream, state: State, cli: Arc<Cli>) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<AgentRequest>(&line) {
            Ok(req) => dispatch(req, &state, &cli).await,
            Err(e) => AgentResponse::Error {
                message: format!("bad request: {e}"),
            },
        };
        write.write_all(resp.to_line().as_bytes()).await?;
    }
    Ok(())
}

async fn dispatch(req: AgentRequest, state: &State, cli: &Cli) -> AgentResponse {
    match req {
        AgentRequest::Status => AgentResponse::Status(status(state).await),
        AgentRequest::Disconnect => match disconnect(state).await {
            Ok(()) => AgentResponse::Ok,
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::NewIdentity => match new_identity(state).await {
            Ok(()) => AgentResponse::Ok,
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::Connect {
            control_plane,
            account,
            server,
            exit,
            country,
            kill_switch,
        } => {
            let req = ConnectRequest {
                control_plane,
                control_plane_addrs: Vec::new(), // `connect` fills this for the kill switch
                account,
                server,
                exit,
                entry: None,
                country,
                city: None,
                key_file: cli.key_file.clone(),
                mtu: None,
                keep_system_dns: cli.keep_system_dns,
                exclude: Vec::new(),
                measure_delay: true,
                rekey_interval: None,
            };
            match connect(state, req, kill_switch).await {
                Ok(()) => AgentResponse::Ok,
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
    }
}

async fn status(state: &State) -> TunnelStatus {
    let mut guard = state.lock().await;
    // If the tunnel task has exited on its own, drop it.
    if let Some(a) = &guard.active {
        if a.task.is_finished() {
            guard.active = None;
        }
    }
    match &guard.active {
        None => TunnelStatus::default(),
        Some(a) => {
            let stats = a
                .handle
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|h| h.stats())
                .unwrap_or_default();
            // Refine the event-driven phase with live handshake state: a `Connecting` phase is
            // promoted to `Connected` once the engine reports a completed handshake.
            let raw_phase = *a.phase.lock().unwrap();
            let phase = match raw_phase {
                ConnPhase::Connecting if stats.handshake_age_secs.is_some() => ConnPhase::Connected,
                other => other,
            };

            let meta = a.meta.lock().unwrap();
            let Some(m) = meta.as_ref() else {
                // Active but between attempts (selecting / reconnecting): report the phase so
                // the UI can show progress, but there's no connection detail yet.
                return TunnelStatus {
                    phase,
                    ..Default::default()
                };
            };
            TunnelStatus {
                connected: phase.is_connected(),
                phase,
                server_id: m.server_id.clone(),
                exit_id: m.exit_id.clone(),
                assigned_ip: Some(m.assigned_ip.clone()),
                uptime_secs: m.started.elapsed().as_secs(),
                tx_bytes: stats.tx_bytes,
                rx_bytes: stats.rx_bytes,
                active_peers: stats.active_peers,
                handshake_age_secs: stats.handshake_age_secs,
                transport: m.transport.clone(),
                daita: m.daita,
                kill_switch: m.kill_switch,
                stealth: m.stealth,
                post_quantum: m.post_quantum,
            }
        }
    }
}

/// How long a DNS lookup may hold a connect request.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

async fn connect(state: &State, mut req: ConnectRequest, kill_switch: bool) -> Result<()> {
    if kill_switch {
        // A change of server keeps the kill switch active, and that blocks DNS outside the
        // tunnel. So find the control plane while the current session is still up.
        let known = state
            .lock()
            .await
            .active
            .as_ref()
            .and_then(|a| known_addrs(&a.control_plane, &a.control_plane_addrs, &req));
        req.control_plane_addrs = match known {
            Some(addrs) => addrs,
            None => {
                recover_from_crash().await;
                tokio::time::timeout(RESOLVE_TIMEOUT, ControlClient::resolve(&req.control_plane))
                    .await
                    .context("DNS did not answer")
                    .and_then(|r| r)
                    .context(
                        "cannot find the control plane (an active kill switch blocks DNS; \
                     disconnect first to remove it)",
                    )?
            }
        };
    }
    stop_active(state).await;
    if !kill_switch {
        release_kill_switch().await?;
    }

    // Always-on: the supervisor keeps the tunnel up across server death / network changes,
    // re-resolving and reconnecting as needed. `meta` and `handle` are shared cells it
    // updates on each (re)connect so `status` reflects the current server and throughput.
    let meta: Arc<StdMutex<Option<ConnMeta>>> = Arc::new(StdMutex::new(None));
    let phase: Arc<StdMutex<ConnPhase>> = Arc::new(StdMutex::new(ConnPhase::Selecting));
    let handle: Arc<StdMutex<Option<WeakEngineHandle<TunDevice>>>> = Arc::new(StdMutex::new(None));
    let (stop_tx, stop_rx) = watch::channel(false);
    let (new_id_tx, new_id_rx) = watch::channel(0u64);

    let control_plane = req.control_plane.clone();
    let control_plane_addrs = req.control_plane_addrs.clone();

    let meta_task = meta.clone();
    let phase_task = phase.clone();
    let handle_task = handle.clone();
    let task = tokio::spawn(async move {
        run_supervised(
            req,
            kill_switch,
            ReconnectPolicy::default(),
            stop_rx,
            new_id_rx,
            move |h| *handle_task.lock().unwrap() = Some(h.downgrade()),
            move |ev| {
                // Track the lifecycle phase for the UI, and cache per-connection metadata.
                let mut phase = phase_task.lock().unwrap();
                match ev {
                    ConnEvent::Selecting => *phase = ConnPhase::Selecting,
                    ConnEvent::Connecting(i) => {
                        *phase = ConnPhase::Connecting;
                        *meta_task.lock().unwrap() = Some(ConnMeta {
                            server_id: i.server_id,
                            exit_id: i.exit_id,
                            assigned_ip: i.assigned_ip,
                            stealth: i.stealth,
                            post_quantum: i.post_quantum,
                            transport: Some(i.transport),
                            daita: i.daita,
                            kill_switch,
                            started: Instant::now(),
                        });
                    }
                    ConnEvent::Reconnecting { .. } => *phase = ConnPhase::Reconnecting,
                    ConnEvent::NewIdentity => *phase = ConnPhase::Selecting,
                    ConnEvent::Stopped => {
                        *phase = ConnPhase::Disconnected;
                        *meta_task.lock().unwrap() = None;
                    }
                }
            },
        )
        .await
    });

    state.lock().await.active = Some(Active {
        meta,
        phase,
        handle,
        stop: stop_tx,
        new_id: new_id_tx,
        task,
        control_plane,
        control_plane_addrs,
    });
    Ok(())
}

/// Trigger a "new identity" on the active connection: the supervisor rotates the device key
/// and reconnects to a different exit. Errors if nothing is connected.
async fn new_identity(state: &State) -> Result<()> {
    let guard = state.lock().await;
    let active = guard.active.as_ref().context("not connected")?;
    active.new_id.send_modify(|v| *v += 1);
    info!("new identity requested");
    Ok(())
}

/// The control-plane addresses that the current session already uses, if `req` is for the same
/// control plane.
fn known_addrs(url: &str, addrs: &[SocketAddr], req: &ConnectRequest) -> Option<Vec<SocketAddr>> {
    (url == req.control_plane && !addrs.is_empty()).then(|| addrs.to_vec())
}

/// A deliberate disconnect: stop the tunnel, then remove the kill switch. This also removes a
/// kill switch that a crashed agent left.
async fn disconnect(state: &State) -> Result<()> {
    stop_active(state).await;
    release_kill_switch().await
}

/// Stop the current tunnel, if there is one. The kill switch, if active, stays active.
async fn stop_active(state: &State) {
    let active = state.lock().await.active.take();
    if let Some(a) = active {
        let _ = a.stop.send(true);
        // Give the supervisor time to tear down the current tunnel, then ensure it's done.
        let _ = tokio::time::timeout(Duration::from_secs(6), a.task).await;
        info!("disconnected");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_reused_only_for_the_same_control_plane() {
        let req = |url: &str| ConnectRequest {
            control_plane: url.into(),
            control_plane_addrs: Vec::new(),
            account: String::new(),
            server: None,
            exit: None,
            entry: None,
            country: None,
            city: None,
            key_file: PathBuf::new(),
            mtu: None,
            keep_system_dns: false,
            exclude: Vec::new(),
            measure_delay: true,
            rekey_interval: None,
        };
        let addrs = ["198.51.100.1:443".parse().unwrap()];
        let known = known_addrs("https://cp", &addrs, &req("https://cp"));
        assert_eq!(known.as_deref(), Some(&addrs[..]));
        assert!(known_addrs("https://cp", &addrs, &req("https://other")).is_none());
        // A session without the kill switch has no stored addresses.
        assert!(known_addrs("https://cp", &[], &req("https://cp")).is_none());
    }
}
