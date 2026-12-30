//! Shared client tunnel logic, used by both the `oxide-client` CLI and the privileged
//! `oxide-agentd`.
//!
//! Two phases:
//!   * [`resolve_connection`] — talk to the control plane (select server, post-quantum
//!     encapsulation, device registration) and produce a local interface config + peer.
//!     No privileges needed.
//!   * [`run_tunnel`] — bring up the TUN device, install routing/kill-switch/DNS, run the
//!     engine until a caller-supplied `stop` future resolves, then undo the host changes.
//!     The kill switch stays active until the caller uses [`release_kill_switch`].
//!     Requires `CAP_NET_ADMIN`. A `on_ready` callback hands back the [`EngineHandle`] so
//!     a supervisor (the agent) can read live stats.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ipnet::IpNet;
use tracing::{debug, info, warn};

use oxide_common::api::{RegisterDeviceResponse, ServerInfo};
use oxide_common::killswitch::PermittedEndpoint;
use oxide_common::{keys, secret_file, InterfaceConfig, PublicKey, SecretKey, TransportKind};
use oxide_control_client::ControlClient;
use oxide_net::{bring_up_interface, dns, killswitch, netlink, Netlink, TunDevice};
use oxide_wg_core::{Daita, Engine, EngineHandle, MimicTransport, PeerParams, Transport};

mod host;
pub mod latency;
mod mtu;
pub mod reconnect;
pub mod split;
#[cfg(test)]
mod supervise_tests;
pub use host::{recover_from_crash, release_kill_switch};
use host::{Host, HostState, SystemHost};
pub use reconnect::{ConnEvent, ConnInfo, ReconnectPolicy, TunnelOutcome};

/// The tunnel interface name.
pub const IFNAME: &str = "oxide0";

/// A control-plane connection request.
#[derive(Debug, Clone)]
pub struct ConnectRequest {
    pub control_plane: String,
    /// Addresses of the control-plane host. If this is not empty, no DNS lookup is done.
    /// [`run_supervised`] fills it before it activates the kill switch, which blocks DNS.
    pub control_plane_addrs: Vec<SocketAddr>,
    pub account: String,
    /// Explicit single-hop server id (else auto-select).
    pub server: Option<String>,
    /// Multihop exit id (implies multihop).
    pub exit: Option<String>,
    /// Multihop entry id (else auto-selected).
    pub entry: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub key_file: PathBuf,
    pub mtu: Option<u32>,
    /// Do not change the DNS configuration. The queries can then go around the tunnel.
    pub keep_system_dns: bool,
    /// Server ids to avoid when auto-selecting (used on reconnect to skip a just-failed
    /// server). Ignored when an explicit `server`/`exit` is set.
    pub exclude: Vec<String>,
    /// Break a tie between servers with equal load by a delay probe to each. The kill switch blocks
    /// these probes, so [`run_supervised`] turns this off when the switch is on.
    pub measure_delay: bool,
    /// If set (and the connection is post-quantum + single-hop), rotate the PQ-derived PSK on
    /// this interval — re-encapsulate to the server's PQ key, re-register
    /// the fresh ciphertext, and swap the peer's PSK in place (no reconnect). `None` = off.
    pub rekey_interval: Option<Duration>,
}

/// The resolved local config for a connection.
pub struct Resolved {
    pub iface: InterfaceConfig,
    pub peers: Vec<PeerParams>,
    pub server_id: Option<String>,
    /// The multihop entry.
    pub entry_id: Option<String>,
    pub exit_id: Option<String>,
    /// The server's post-quantum public key (base64), if it runs PQ — kept so the rekey driver
    /// can re-encapsulate to it. Only populated for single-hop (rekey targets single-hop).
    pub pq_public_key: Option<String>,
}

impl Resolved {
    pub fn stealth(&self) -> bool {
        self.iface.obfuscation_key.is_some()
    }
    pub fn post_quantum(&self) -> bool {
        self.peers.iter().any(|p| p.preshared_key.is_some())
    }
    pub fn assigned_ip(&self) -> String {
        self.iface.address.to_string()
    }
}

/// The control plane gave values that a client cannot use for this server, so a new attempt with
/// the same server also fails.
#[derive(Debug)]
struct BadServer(String);

impl std::fmt::Display for BadServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the client cannot use the server {}", self.0)
    }
}

/// Resolve a connection via the control plane (no privileges required).
pub async fn resolve_connection(req: &ConnectRequest) -> Result<Resolved> {
    let account = req.account.replace(' ', "");
    let device_key = load_or_create_key(&req.key_file)?;
    let device_pub = keys::public_from_secret(&device_key);
    let cc = ControlClient::pinned(&req.control_plane, &req.control_plane_addrs)?;

    // The single-hop server's PQ public key (base64), captured so the rekey driver can
    // re-encapsulate. `None` for multihop (rekey targets single-hop in v1).
    let mut entry_used = None;
    let (reg, psk, server_id, exit_id, pq_public_key) = if let Some(exit_id) = &req.exit {
        let servers = cc
            .list_servers_for_device(&account, &device_pub)
            .await
            .context("listing servers")?;
        let entry_id = match &req.entry {
            Some(e) => e.clone(),
            None => pick_entry(&servers, exit_id, req).await?,
        };
        entry_used = Some(entry_id.clone());
        info!(entry = %entry_id, exit = %exit_id, "multihop path");
        let (pq_ct, psk) = match servers
            .into_iter()
            .find(|s| &s.id == exit_id)
            .and_then(|s| s.pq_public_key)
        {
            Some(pk_b64) => {
                let pk = B64.decode(&pk_b64).context("bad PQ public key")?;
                let (ct, shared) =
                    oxide_pq::encapsulate(&pk).context("post-quantum encapsulation failed")?;
                info!("post-quantum handshake enabled (multihop)");
                (Some(B64.encode(ct)), Some(shared))
            }
            None => (None, None),
        };
        let reg = cc
            .register_device_multihop(&account, device_pub, &entry_id, exit_id, pq_ct.as_deref())
            .await
            .context("registering device (multihop)")?;
        (reg, psk, None, Some(exit_id.clone()), None)
    } else {
        let chosen = match &req.server {
            Some(id) => cc
                .list_servers(&account)
                .await
                .context("listing servers")?
                .into_iter()
                .find(|s| &s.id == id)
                .with_context(|| format!("no such server: {id}"))?,
            // The control plane does not know the delay to a server, so choose here.
            None => {
                let servers = cc
                    .list_servers_for_device(&account, &device_pub)
                    .await
                    .context("listing servers")?;
                let tied = reconnect::least_loaded(
                    &servers,
                    req.country.as_deref(),
                    req.city.as_deref(),
                    &req.exclude,
                );
                nearest_server(&tied, req.measure_delay)
                    .await
                    .cloned()
                    .context("no healthy server available (all excluded / down)")?
            }
        };
        info!(server = %chosen.id, endpoint = %chosen.endpoint, "selected server");
        let (pq_ct, psk) = match &chosen.pq_public_key {
            Some(pk_b64) => {
                let pk = B64.decode(pk_b64).context("bad PQ public key")?;
                let (ct, shared) =
                    oxide_pq::encapsulate(&pk).context("post-quantum encapsulation failed")?;
                info!("post-quantum handshake enabled");
                (Some(B64.encode(ct)), Some(shared))
            }
            None => (None, None),
        };
        let id = chosen.id.clone();
        let server_pq = chosen.pq_public_key.clone();
        let reg = cc
            .register_device(&account, device_pub, &id, pq_ct.as_deref())
            .await
            .context("registering device")?;
        (reg, psk, Some(id), None, server_pq)
    };
    info!(assigned_ip = %reg.assigned_ip, endpoint = %reg.server.endpoint, "device registered");

    let (mut iface, peer) = resolve_registration(device_key, &reg, req.mtu, psk).map_err(|e| {
        // With multihop, only the entry can change.
        let used = entry_used.clone().or_else(|| server_id.clone());
        e.context(BadServer(used.unwrap_or_default()))
    })?;
    if req.keep_system_dns {
        iface.dns = None;
        iface.keep_system_dns = true;
    }
    Ok(Resolved {
        iface,
        peers: vec![peer],
        server_id,
        entry_id: entry_used,
        exit_id,
        pq_public_key,
    })
}

/// The nearest of servers with equal load. The first one, if there is no measurement.
async fn nearest_server<'a>(tied: &[&'a ServerInfo], measure: bool) -> Option<&'a ServerInfo> {
    if measure && tied.len() > 1 {
        if let Some(i) = latency::nearest(tied, latency::CHOICE_TIMEOUT).await {
            return Some(tied[i]);
        }
        warn!(
            "no server answered a delay probe, so the first one is used. A firewall that drops \
             TCP hides a server with a stealth transport or an older version"
        );
    }
    tied.first().copied()
}

/// A mesh-join request (the private overlay of the account's own devices).
#[derive(Debug, Clone)]
pub struct MeshRequest {
    pub control_plane: String,
    pub account: String,
    /// The UDP endpoint (host:port) other mesh devices can reach this one at. If the
    /// port is 0, an ephemeral port is bound and its real number reported.
    pub endpoint: SocketAddr,
    pub key_file: PathBuf,
    pub mtu: Option<u32>,
}

/// Join the account's private mesh and resolve a local config: our mesh IP plus one
/// WireGuard peer per other device (each pinned to its mesh `/32`). No privileges needed.
///
/// Unlike [`resolve_connection`], no peer carries a default route — the interface holds
/// the mesh subnet (`address` is a `/16`), so only mesh traffic crosses the tunnel and
/// normal internet egress is untouched. This is the "Tailscale, but actually private"
/// side of the hybrid; combine with a `connect` for an exit.
pub async fn resolve_mesh(req: &MeshRequest) -> Result<Resolved> {
    let account = req.account.replace(' ', "");
    let device_key = load_or_create_key(&req.key_file)?;
    let device_pub = keys::public_from_secret(&device_key);
    let cc = ControlClient::new(&req.control_plane);

    let reg = cc
        .mesh_register(&account, device_pub, &req.endpoint.to_string())
        .await
        .context("registering device in mesh")?;
    let address: IpNet = reg
        .mesh_ip
        .parse()
        .with_context(|| format!("bad mesh_ip from control plane: {}", reg.mesh_ip))?;
    info!(mesh_ip = %address, peers = reg.peers.len(), "joined mesh");

    let mut peers = Vec::with_capacity(reg.peers.len());
    for p in &reg.peers {
        if p.public_key == device_pub {
            continue; // never peer with ourselves
        }
        let peer_ip: IpAddr = p
            .mesh_ip
            .split('/')
            .next()
            .unwrap_or(&p.mesh_ip)
            .parse()
            .with_context(|| format!("bad mesh peer ip: {}", p.mesh_ip))?;
        let endpoint: SocketAddr = p
            .endpoint
            .parse()
            .with_context(|| format!("bad mesh peer endpoint: {}", p.endpoint))?;
        peers.push(PeerParams {
            public_key: p.public_key,
            preshared_key: None,
            endpoint: Some(endpoint),
            allowed_ips: vec![IpNet::from(peer_ip)],
            persistent_keepalive: Some(25),
        });
    }

    let iface = InterfaceConfig {
        private_key: device_key,
        address,
        address6: None,
        listen_port: Some(req.endpoint.port()),
        mtu: req.mtu,
        dns: None,
        keep_system_dns: false,
        obfuscation_key: None,
        pq_private_seed: None,
        decoy_backend: None,
        transport: TransportKind::default(),
        daita: false,
        daita_adaptive: false,
        split_include: Vec::new(),
        split_exclude: Vec::new(),
    };
    Ok(Resolved {
        iface,
        peers,
        server_id: None,
        entry_id: None,
        exit_id: None,
        pq_public_key: None, // mesh has no exit server to rekey against
    })
}

/// Select an entry for multihop: a healthy server with the lowest load that is not the exit. The
/// location of the request applies to the entry. A server that failed recently is used only if
/// there is no other one.
async fn pick_entry(servers: &[ServerInfo], exit_id: &str, req: &ConnectRequest) -> Result<String> {
    let find = |exclude: &[String]| {
        let mut exclude = exclude.to_vec();
        exclude.push(exit_id.to_string());
        reconnect::least_loaded(
            servers,
            req.country.as_deref(),
            req.city.as_deref(),
            &exclude,
        )
    };
    let mut tied = find(&req.exclude);
    if tied.is_empty() {
        tied = find(&[]);
    }
    nearest_server(&tied, req.measure_delay)
        .await
        .map(|s| s.id.clone())
        .context("no healthy server is available as the multihop entry")
}

/// Turn a control-plane registration into a local interface config + server peer.
pub fn resolve_registration(
    device_key: SecretKey,
    reg: &RegisterDeviceResponse,
    mtu: Option<u32>,
    psk: Option<[u8; 32]>,
) -> Result<(InterfaceConfig, PeerParams)> {
    let address: IpNet = reg
        .assigned_ip
        .parse()
        .with_context(|| format!("bad assigned_ip: {}", reg.assigned_ip))?;
    let endpoint: SocketAddr = reg
        .server
        .endpoint
        .parse()
        .with_context(|| format!("bad server endpoint: {}", reg.server.endpoint))?;

    // The registration is always for a full tunnel, so there must be a resolver inside it. Without
    // one from the operator, use the server itself: if it has no resolver, DNS fails and does not
    // leak.
    let given: Option<IpAddr> = match &reg.dns {
        Some(dns) => Some(dns.parse().with_context(|| format!("bad dns: {dns}"))?),
        None => None,
    };
    let dns = match given {
        // The route to the endpoint goes around the tunnel, and so would the queries.
        Some(dns) if dns != endpoint.ip() => dns,
        _ => {
            let ip = &reg.server.tunnel_ip;
            warn!(
                dns = %ip,
                "the server gives no DNS address in the tunnel; using its tunnel address. If names \
                 do not resolve, the server has no resolver there"
            );
            ip.parse().with_context(|| format!("bad tunnel_ip: {ip}"))?
        }
    };

    let obfuscation_key = match &reg.obfuscation_key {
        Some(k) => Some(
            k.parse()
                .context("bad obfuscation key from control plane")?,
        ),
        None => None,
    };
    // The server tells us which transport it expects. Without one, the back-compat rule of
    // `transport_kind` applies (obfs if there is a key, else plain).
    let transport = match reg.transport.as_deref() {
        Some(name) => TransportKind::from_label(name)
            .with_context(|| format!("the server has an unknown transport: {name}"))?,
        None => TransportKind::default(),
    };
    let iface = InterfaceConfig {
        private_key: device_key,
        address,
        address6: None,
        listen_port: None,
        mtu,
        dns: Some(dns),
        keep_system_dns: false,
        obfuscation_key,
        pq_private_seed: None,
        decoy_backend: None,
        transport,
        daita: reg.daita,
        // Adaptive pacing isn't distributed via the control plane yet — a static-config choice.
        daita_adaptive: false,
        split_include: Vec::new(),
        split_exclude: Vec::new(),
    };
    let peer = PeerParams {
        public_key: reg.server.public_key,
        preshared_key: psk,
        endpoint: Some(endpoint),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        persistent_keepalive: Some(25),
    };
    Ok((iface, peer))
}

/// Build the client-side [`Transport`] the config selects. Stealth transports need the
/// shared `key`; the TLS-mimicry (TCP) transport connects to a peer's endpoint. The QUIC
/// transport is used without decoy-forwarding client-side (decoy is a server concern).
async fn build_client_transport(
    kind: TransportKind,
    bind_port: u16,
    peers: &[PeerParams],
    key: Option<[u8; 32]>,
) -> Result<Transport> {
    let req_key = || key.context("this transport requires interface.obfuscation_key");
    // Dual-stack bind ([::]:port, IPV6_V6ONLY off) so the client can dial a v4 or v6 server
    // endpoint from one socket (falls back to 0.0.0.0 if IPv6 is disabled).
    let bind_udp = || async {
        let std_sock =
            oxide_net::bind_dual_stack(bind_port).context("binding client UDP socket")?;
        tokio::net::UdpSocket::from_std(std_sock).context("binding client UDP socket")
    };
    match kind {
        TransportKind::Plain => Ok(Transport::plain(bind_udp().await?)),
        TransportKind::Obfs => {
            info!("stealth: obfuscated transport");
            Ok(Transport::obfuscated(bind_udp().await?, req_key()?))
        }
        TransportKind::Quic => {
            info!("stealth: QUIC mimicry");
            Ok(Transport::quic_mimic(bind_udp().await?, req_key()?))
        }
        TransportKind::Mimic => {
            let server = peers
                .iter()
                .find_map(|p| p.endpoint)
                .context("TLS-mimicry client needs a peer with an endpoint")?;
            info!(%server, "stealth: TLS mimicry (TCP)");
            let m = MimicTransport::connect(server, req_key()?)
                .await
                .context("connecting TLS-mimicry transport")?;
            Ok(Transport::mimic(m))
        }
    }
}

/// Resolve the original default gateway (and its egress ifindex) for `ip`'s address family,
/// so a route can be pinned around the tunnel through the correct-family gateway — a v6
/// endpoint/exclude must pin via the v6 default, not the v4 one.
async fn default_gw_for(nl: &Netlink, ip: IpAddr) -> Result<(IpAddr, u32)> {
    let v6 = ip.is_ipv6();
    let (gw, dev) = netlink::default_route_family(v6)?.with_context(|| {
        format!(
            "no {} default route found; cannot pin routes around the tunnel",
            if v6 { "IPv6" } else { "IPv4" }
        )
    })?;
    let dev_idx = nl
        .link_index(&dev)
        .await
        .context("resolving egress interface index")?;
    Ok((gw, dev_idx))
}

/// How long a transport may take to connect when there is no [`ReconnectPolicy`].
const TRANSPORT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Bring up the interface, install routing/kill-switch/DNS, and run the engine until `stop`
/// resolves. `on_ready` receives the engine handle once it's running (for live stats).
///
/// Routes and DNS are restored on every return path, also after an error in the setup.
///
/// `kill_switch` is `Some` to activate the kill switch. Its value is the control-plane addresses
/// that must stay reachable; the VPN server is always permitted. This function never removes the
/// kill switch: when the tunnel ends for a reason that the user did not ask for, traffic must
/// stay blocked. The caller uses [`release_kill_switch`] after a deliberate disconnect.
///
/// `policy` is the liveness watchdog. `Some` = a lost link returns `LinkDead` so that
/// [`run_supervised`] can connect again; `None` = run until the engine ends or `stop` fires (mesh
/// / static `up`, where there's nothing to fail over to and a peerless mesh is legitimate).
pub async fn run_tunnel<Stop, Ready>(
    iface: &InterfaceConfig,
    peers: Vec<PeerParams>,
    kill_switch: Option<&[SocketAddr]>,
    policy: Option<ReconnectPolicy>,
    stop: Stop,
    on_ready: Ready,
) -> Result<TunnelOutcome>
where
    Stop: Future<Output = ()>,
    Ready: FnOnce(EngineHandle<TunDevice>),
{
    let nl = Netlink::connect().context("opening netlink")?;
    let (tun, tun_idx) = bring_up_interface(&nl, IFNAME, iface)
        .await
        .context("bringing up tun interface")?;
    info!(iface = IFNAME, addr = %iface.address, mtu = iface.mtu(), "interface up");
    // Only one process can have the interface, so all that is left is from a crashed client.
    host::recover(&nl).await?;
    let mut state = HostState::default();
    let result = configure_and_run(
        &nl,
        (tun, tun_idx),
        &mut state,
        iface,
        peers,
        kill_switch,
        policy,
        stop,
        on_ready,
    )
    .await;
    state.restore(&nl, tun_idx).await;
    result
}

/// The body of [`run_tunnel`]. It records each host change in `state` before it makes it, so the
/// caller can undo a partial setup.
#[allow(clippy::too_many_arguments)]
async fn configure_and_run<Stop, Ready>(
    nl: &Netlink,
    (tun, tun_idx): (TunDevice, u32),
    state: &mut HostState,
    iface: &InterfaceConfig,
    peers: Vec<PeerParams>,
    kill_switch: Option<&[SocketAddr]>,
    policy: Option<ReconnectPolicy>,
    stop: Stop,
    on_ready: Ready,
) -> Result<TunnelOutcome>
where
    Stop: Future<Output = ()>,
    Ready: FnOnce(EngineHandle<TunDevice>),
{
    // Plan routing from the peers' allowed_ips + the interface's split config: which family
    // (if any) is full-tunnel, which CIDRs route via the tunnel (include), and which are
    // pinned around it (exclude). See `split::plan_routes`.
    let allowed: Vec<IpNet> = peers
        .iter()
        .flat_map(|p| p.allowed_ips.iter().copied())
        .collect();
    let plan = split::plan_routes(&allowed, &iface.split_include, &iface.split_exclude);
    // Fail before touching the routing table: the kill switch permits only the tunnel + the
    // server endpoint, so excluded CIDRs (which must reach the underlay) can't coexist.
    if kill_switch.is_some() && !plan.via_gateway.is_empty() {
        anyhow::bail!(
            "--kill-switch is incompatible with split_exclude: excluded CIDRs route around \
             the tunnel and the kill switch would block them"
        );
    }

    if plan.is_full_tunnel() && iface.dns.is_none() && !iface.keep_system_dns {
        anyhow::bail!(
            "a full tunnel needs a DNS server: the system resolver is usually on the local \
             network, so the queries would go around the tunnel. Set `dns`, or permit this with \
             `keep_system_dns` (`--keep-system-dns`)"
        );
    }

    let mut full_tunnel_endpoint: Option<SocketAddr> = None;
    // The server needs a route around the tunnel, and the queries would use it too.
    if let Some(dns) = iface.dns.filter(|_| plan.is_full_tunnel()) {
        if peers
            .iter()
            .any(|p| p.endpoint.is_some_and(|e| e.ip() == dns))
        {
            anyhow::bail!(
                "the DNS server {dns} is also the VPN server, so the queries would go around the \
                 tunnel. Set `dns` to the tunnel address of the server"
            );
        }
    }

    // Full-tunnel: pin the server endpoint via the current default gateway BEFORE swinging
    // the default, or the encrypted UDP would recurse into the tunnel. The gateway is
    // resolved for the endpoint's own family (a v6 endpoint pins via the v6 default).
    if plan.is_full_tunnel() {
        let endpoint = peers
            .iter()
            .find_map(|p| p.endpoint)
            .context("full-tunnel peer must have an endpoint")?;
        let (gw, dev_idx) = default_gw_for(nl, endpoint.ip()).await?;
        state.endpoint_pin = Some((endpoint.ip(), gw, dev_idx));
        match nl.add_host_route_via(endpoint.ip(), gw, dev_idx).await {
            Ok(()) => {}
            // Our own old routes are gone, so this one is from the user. It is as specific as
            // ours, so it also keeps the server out of the tunnel. Do not remove it later.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                state.endpoint_pin = None;
                info!(server = %endpoint.ip(), "the host already has a route to the server");
            }
            Err(e) => return Err(e).context("pinning server endpoint route"),
        }
        // Block IPv6 before IPv4 moves, so that an application never sees a tunnel on IPv4 and
        // the original route on IPv6.
        if plan.block_v6 {
            state.v6_blocked = true;
            nl.block_v6_default()
                .await
                .context("blocking the IPv6 default route")?;
            info!("the tunnel carries only IPv4; the IPv6 default route is unreachable");
        }
        if plan.full_tunnel_v4 {
            state.default_v4 = true;
            nl.set_default_v4_via_dev(tun_idx)
                .await
                .context("swinging IPv4 default into tunnel")?;
        }
        if plan.full_tunnel_v6 {
            state.default_v6 = true;
            nl.set_default_v6_via_dev(tun_idx)
                .await
                .context("swinging IPv6 default into tunnel")?;
        }
        info!(server = %endpoint.ip(), via = %gw, "default route swung into tunnel");
        full_tunnel_endpoint = Some(endpoint);
    }

    // Include-mode CIDRs: route each on-link via the tunnel device. This is what used to
    // require a manual `ip route add <cidr> dev oxide0`.
    for cidr in &plan.via_tunnel {
        match nl.add_route_dev(*cidr, tun_idx).await {
            Ok(()) => {
                state.tunnel_routes.push(*cidr);
                info!(%cidr, "routed via tunnel (split include)");
            }
            // The interface subnet is auto-routed when its address is assigned; a duplicate
            // route is not an error we should fail the connect over.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                debug!(%cidr, "tunnel route already present; leaving it in place");
            }
            Err(e) => return Err(e).context("installing split-include tunnel route"),
        }
    }

    // Exclude-mode CIDRs: pin around the tunnel via the original default gateway of each
    // CIDR's own family (v6 excludes pin via the v6 default).
    for cidr in &plan.via_gateway {
        let (gw, dev_idx) = default_gw_for(nl, cidr.addr()).await?;
        nl.add_route_via(*cidr, gw, dev_idx)
            .await
            .context("pinning split-exclude route")?;
        state.gateway_pins.push((*cidr, gw, dev_idx));
        info!(%cidr, via = %gw, "pinned around tunnel (split exclude)");
    }

    if let Some(d) = iface.dns {
        // If the local network has the same addresses, its route is more specific than the
        // tunnel's, and the queries would stay there. A host route is more specific than both.
        if plan.is_full_tunnel() {
            let host = IpNet::from(d);
            nl.add_route_dev(host, tun_idx)
                .await
                .with_context(|| format!("routing the DNS server {d} into the tunnel"))?;
            state.tunnel_routes.push(host);
        }
        state.dns = Some(dns::set_dns(IFNAME, &[d]).context("setting tunnel DNS")?);
        info!(dns = %d, backend = ?dns::detect_backend(), "tunnel DNS installed");
    }

    let kind = iface.transport_kind();
    if let Some(control_plane) = kill_switch {
        let ep = full_tunnel_endpoint
            .context("--kill-switch requires a full-tunnel (0.0.0.0/0) peer with an endpoint")?;
        killswitch::enable(
            IFNAME,
            &permitted_endpoints(control_plane, Some((ep, kind))),
        )
        .context("enabling kill switch")?;
        info!(server = %ep, "kill switch enabled");
    }

    let bind_port = iface.listen_port.unwrap_or(0);
    if iface.daita && !kind.is_stealth() {
        anyhow::bail!("daita = true requires a stealth transport (obfs / quic / mimic)");
    }
    tokio::pin!(stop);
    // Here the route to the server and the kill switch are those of the tunnel's own packets.
    let measured = tokio::select! {
        _ = &mut stop => return Ok(TunnelOutcome::Disconnected),
        mtu = mtu::choose(iface, &peers) => mtu,
    };
    if let Some(mtu) = measured {
        nl.set_up_mtu(tun_idx, mtu)
            .await
            .context("setting the tunnel MTU")?;
        info!(mtu, "tunnel MTU set for the path to the server");
    }
    let key = iface.obfuscation_key.as_ref().map(|k| *k.as_bytes());
    let connect_limit = policy.map_or(TRANSPORT_CONNECT_TIMEOUT, |p| p.connect_timeout);
    let connected = tokio::select! {
        _ = &mut stop => return Ok(TunnelOutcome::Disconnected),
        r = tokio::time::timeout(
            connect_limit,
            build_client_transport(kind, bind_port, &peers, key),
        ) => r.unwrap_or_else(|_| Err(anyhow::anyhow!("the transport did not connect in time"))),
    };
    let transport = match connected {
        Ok(t) => t,
        // `mimic` connects a TCP stream here, so a dead server is an error, not a lost
        // handshake. For the supervisor it is the same event.
        Err(e) if policy.is_some() && kind == TransportKind::Mimic => {
            warn!(error = %format!("{e:#}"), "server unreachable");
            return Ok(TunnelOutcome::LinkDead { was_up: false });
        }
        Err(e) => return Err(e),
    };

    let engine = Engine::build(&iface.private_key, peers, transport, tun);
    // DAITA (traffic-analysis defense): shape client egress. Adaptive (4A) = jittered timing +
    // idle taper; otherwise the constant-rate slot.
    let engine = if iface.daita {
        if iface.daita_adaptive {
            info!("DAITA enabled (client adaptive pacing)");
            engine.with_daita(Daita::client_adaptive())
        } else {
            info!("DAITA enabled (client shaping mode)");
            engine.with_daita(Daita::client())
        }
    } else {
        engine
    };
    let handle = engine.handle();
    on_ready(handle.clone());
    info!("connecting");

    // Liveness watchdog: resolves (yielding `was_up`) once the link is deemed dead, so a
    // supervisor can tear down and reconnect. Never fires while handshakes stay fresh; a
    // `None` policy disables it entirely (the future stays pending).
    let watchdog = {
        let handle = handle.clone();
        async move {
            let Some(policy) = policy else {
                return std::future::pending::<bool>().await;
            };
            let start = std::time::Instant::now();
            let mut ever_up = false;
            let mut tick = tokio::time::interval(policy.poll);
            loop {
                tick.tick().await;
                let s = handle.stats();
                if reconnect::is_up(&s, &policy) {
                    ever_up = true;
                }
                if reconnect::link_dead(&s, ever_up, start.elapsed(), &policy) {
                    return ever_up;
                }
            }
        }
    };

    tokio::select! {
        r = engine.run() => {
            // The engine ends by itself only on a fault, for example a closed `mimic` stream.
            // With a supervisor this is a lost link: it must connect again, not end.
            if policy.is_some() {
                warn!(result = ?r, "engine stopped; tearing down for reconnect");
                let was_up = handle.stats().handshake_age_secs.is_some();
                return Ok(TunnelOutcome::LinkDead { was_up });
            }
            r.context("engine stopped")?;
            Ok(TunnelOutcome::Disconnected)
        }
        _ = &mut stop => {
            info!("shutting down");
            Ok(TunnelOutcome::Disconnected)
        }
        was_up = watchdog => {
            warn!("tunnel link is dead (no handshake); tearing down for reconnect");
            Ok(TunnelOutcome::LinkDead { was_up })
        }
    }
}

/// The endpoints that the kill switch permits: the control plane (HTTP, so TCP) and, during a
/// tunnel, the server with the protocol of its transport.
fn permitted_endpoints(
    control_plane: &[SocketAddr],
    server: Option<(SocketAddr, TransportKind)>,
) -> Vec<PermittedEndpoint> {
    let server = server.map(|(addr, kind)| match kind {
        TransportKind::Mimic => PermittedEndpoint::tcp(addr),
        TransportKind::Plain | TransportKind::Obfs | TransportKind::Quic => {
            PermittedEndpoint::udp(addr)
        }
    });
    server
        .into_iter()
        .chain(control_plane.iter().copied().map(PermittedEndpoint::tcp))
        .collect()
}

/// Everything the rekey driver needs to rotate the PQ PSK on a live single-hop connection.
struct RekeyContext {
    control_plane: String,
    control_plane_addrs: Vec<SocketAddr>,
    account: String,
    device_pub: PublicKey,
    server_id: String,
    /// The server's decoded PQ public key, to re-encapsulate against.
    server_pq_public_key: Vec<u8>,
    /// The peer to rotate — endpoint/allowed-ips/keepalive are preserved; only the PSK changes.
    peer: PeerParams,
}

/// Build the rekey context if this connection can rotate its PQ PSK: single-hop (`server_id`
/// set), the server runs PQ (`pq_public_key`), and the sole peer already uses a PSK. Returns
/// `None` otherwise (multihop, no PQ, or a mesh) — the driver simply won't run. Pure.
fn build_rekey_context(req: &ConnectRequest, resolved: &Resolved) -> Option<RekeyContext> {
    let server_id = resolved.server_id.clone()?;
    let server_pq_public_key = B64.decode(resolved.pq_public_key.as_ref()?).ok()?;
    // Single-peer client whose peer already has a PSK (post-quantum actually in use).
    let [peer] = resolved.peers.as_slice() else {
        return None;
    };
    peer.preshared_key?;
    Some(RekeyContext {
        control_plane: req.control_plane.clone(),
        control_plane_addrs: req.control_plane_addrs.clone(),
        account: req.account.replace(' ', ""),
        device_pub: keys::public_from_secret(&resolved.iface.private_key),
        server_id,
        server_pq_public_key,
        peer: peer.clone(),
    })
}

/// Rotate the PQ PSK every `interval`: re-encapsulate to the server's PQ key, push the fresh
/// ciphertext to the control plane, and rotate the local peer. The server rotates on its next
/// poll; until then the old session carries the traffic (see [`EngineHandle::rotate_psk`]). Runs
/// for the tunnel's lifetime (cancelled when the tunnel ends). A failed rotation is logged and
/// retried at the next interval.
async fn rekey_loop(
    ctx: RekeyContext,
    handle_rx: tokio::sync::watch::Receiver<Option<EngineHandle<TunDevice>>>,
    interval: Duration,
) {
    let cc = match ControlClient::pinned(&ctx.control_plane, &ctx.control_plane_addrs) {
        Ok(cc) => cc,
        Err(e) => {
            warn!(error = %e, "rekey: no control-plane client; the PSK will not rotate");
            return std::future::pending().await;
        }
    };
    let mut tick = tokio::time::interval(interval);
    tick.tick().await; // the first tick fires immediately; skip it
    loop {
        tick.tick().await;
        let Some(handle) = handle_rx.borrow().clone() else {
            continue; // engine not ready yet
        };
        let Some((ct, psk)) = oxide_pq::encapsulate(&ctx.server_pq_public_key) else {
            warn!("rekey: PQ encapsulation failed");
            continue;
        };
        if let Err(e) = cc
            .register_device(
                &ctx.account,
                ctx.device_pub,
                &ctx.server_id,
                Some(&B64.encode(&ct)),
            )
            .await
        {
            warn!(error = %e, "rekey: re-registration failed; keeping the current PSK");
            continue;
        }
        let mut peer = ctx.peer.clone();
        peer.preshared_key = Some(psk);
        handle.rotate_psk(peer);
        info!("rekey: rotated the post-quantum PSK");
    }
}

/// How often a connected client tells the control plane that it still uses its device. The control
/// plane removes a device after 30 days with no use.
pub const RENEW_INTERVAL: Duration = Duration::from_secs(12 * 3600);

/// Renew the registration of a VPN or mesh device for as long as the caller polls this future.
/// If the device is gone, the server drops the peer and the supervisor registers it again.
pub async fn keep_registered(
    control_plane: &str,
    addrs: &[SocketAddr],
    account: &str,
    device: PublicKey,
    interval: Duration,
) {
    let account = account.replace(' ', "");
    let cc = match ControlClient::pinned(control_plane, addrs) {
        Ok(cc) => cc,
        Err(e) => {
            warn!(error = %e, "no control-plane client; the registration will not renew");
            return std::future::pending().await;
        }
    };
    let mut tick = tokio::time::interval(interval);
    tick.tick().await; // the registration is new, so skip the immediate tick
    loop {
        tick.tick().await;
        if let Err(e) = cc.renew_device(&account, device).await {
            warn!(error = %format!("{e:#}"), "could not renew the device registration");
        }
    }
}

/// Remove the device of the identity that the user left, so that it does not hold an address and
/// one of the devices of the account. If this fails, the control plane removes it later as idle.
async fn remove_device(req: &ConnectRequest, device: PublicKey) {
    let remove = async {
        let cc = ControlClient::pinned(&req.control_plane, &req.control_plane_addrs)?;
        cc.remove_devices(&req.account.replace(' ', ""), Some(device))
            .await
    };
    match tokio::time::timeout(Duration::from_secs(5), remove).await {
        Ok(Ok(_)) => info!("removed the device of the old identity"),
        Ok(Err(e)) => warn!(error = %format!("{e:#}"), "could not remove the old device"),
        Err(_) => warn!("could not remove the old device: no answer in time"),
    }
}

/// Run an **always-on** connection: resolve → tunnel → (on link death) re-select a
/// different server and reconnect, with capped backoff, until `stop` fires. This is the
/// classic-VPN reliability loop — it survives server death and network changes.
///
/// `stop` is a `watch` channel (send `true` to disconnect). `on_ready` is called with a
/// fresh [`EngineHandle`] on every (re)connect so a supervisor can read live stats;
/// `on_event` receives [`ConnEvent`]s for status display.
///
/// After the first attempt starts, no tunnel error ends the loop: each one leads to a new attempt.
///
/// With `kill_switch`, the kill switch is active from before the first control-plane request
/// until the caller uses [`release_kill_switch`]. It stays active across every reconnect and also
/// when this function returns. Between tunnels only the control plane is reachable.
pub async fn run_supervised<Ready, Event>(
    req: ConnectRequest,
    kill_switch: bool,
    policy: ReconnectPolicy,
    stop: tokio::sync::watch::Receiver<bool>,
    new_identity: tokio::sync::watch::Receiver<u64>,
    on_ready: Ready,
    on_event: Event,
) -> Result<()>
where
    Ready: Fn(EngineHandle<TunDevice>) + Clone,
    Event: Fn(ConnEvent),
{
    supervise(
        &SystemHost,
        req,
        kill_switch,
        policy,
        stop,
        new_identity,
        on_ready,
        on_event,
    )
    .await
}

/// The loop of [`run_supervised`], generic over the privileged operations.
#[allow(clippy::too_many_arguments)]
async fn supervise<H, Ready, Event>(
    host: &H,
    mut req: ConnectRequest,
    kill_switch: bool,
    policy: ReconnectPolicy,
    mut stop: tokio::sync::watch::Receiver<bool>,
    new_identity: tokio::sync::watch::Receiver<u64>,
    on_ready: Ready,
    on_event: Event,
) -> Result<()>
where
    H: Host,
    Ready: Fn(EngineHandle<TunDevice>) + Clone,
    Event: Fn(ConnEvent),
{
    req.measure_delay &= !kill_switch;
    let mut attempt: u32 = 0;
    // Servers that recently failed, with when — avoided until the cooldown lapses.
    let mut failed: Vec<(String, std::time::Instant)> = Vec::new();
    // The last new-identity generation we acted on, and the exit we left doing so (excluded
    // from the next selection so a "new identity" always lands on a different server).
    let mut id_gen = *new_identity.borrow();
    let mut identity_exclude: Option<String> = None;

    host.recover().await;

    // The kill switch blocks DNS outside the tunnel, so find the control plane first and use
    // the same addresses for the whole session.
    while kill_switch && req.control_plane_addrs.is_empty() {
        let found = tokio::select! {
            _ = reconnect::stopped(stop.clone()) => return Ok(()),
            r = ControlClient::resolve(&req.control_plane) => r,
        };
        match found {
            Ok(addrs) => req.control_plane_addrs = addrs,
            Err(e) => {
                attempt = attempt.saturating_add(1);
                let wait = reconnect::backoff(attempt, &policy);
                warn!(
                    error = %format!("{e:#}"), ?wait,
                    "cannot find the control plane, so this session has no kill switch yet; retrying. \
                     The kill switch of a crashed client also blocks DNS: `oxide-client unblock` \
                     removes it"
                );
                if sleep_or_stop(wait, &mut stop).await {
                    return Ok(());
                }
            }
        }
    }
    let between_tunnels = permitted_endpoints(&req.control_plane_addrs, None);
    if kill_switch {
        host.arm(&between_tunnels).context("enabling kill switch")?;
        info!("kill switch enabled; it stays active until you disconnect");
    }

    loop {
        if *stop.borrow() {
            break;
        }
        failed.retain(|(_, t)| t.elapsed() < policy.server_cooldown);
        let mut exclude: Vec<String> = failed.iter().map(|(id, _)| id.clone()).collect();
        if let Some(s) = &identity_exclude {
            if !exclude.contains(s) {
                exclude.push(s.clone());
            }
        }
        req.exclude = exclude;

        // Stop permitting the server of the last attempt. If this fails, the old rules (which
        // also drop everything else) are still in place.
        if kill_switch {
            if let Err(e) = host.arm(&between_tunnels) {
                warn!(error = %e, "could not update the kill switch; the old rules stay");
            }
        }

        on_event(ConnEvent::Selecting);
        // A request with no answer must not hold the loop, or a stop, for ever.
        let answer = tokio::select! {
            _ = reconnect::stopped(stop.clone()) => break,
            r = tokio::time::timeout(policy.connect_timeout, resolve_connection(&req)) => r,
        };
        let resolved = match answer
            .unwrap_or_else(|_| Err(anyhow::anyhow!("the control plane did not answer in time")))
        {
            Ok(r) => r,
            Err(e) => {
                attempt = attempt.saturating_add(1);
                let wait = reconnect::backoff(attempt, &policy);
                warn!(error = %format!("{e:#}"), ?wait, "could not resolve a server; retrying");
                if let Some(BadServer(id)) = e.downcast_ref() {
                    failed.push((id.clone(), std::time::Instant::now()));
                }
                if sleep_or_stop(wait, &mut stop).await {
                    break;
                }
                continue;
            }
        };
        let server = resolved
            .server_id
            .clone()
            .or_else(|| resolved.exit_id.clone())
            .unwrap_or_default();
        on_event(ConnEvent::Connecting(ConnInfo {
            server_id: resolved.server_id.clone(),
            exit_id: resolved.exit_id.clone(),
            assigned_ip: resolved.assigned_ip(),
            stealth: resolved.stealth(),
            post_quantum: resolved.post_quantum(),
            transport: resolved.iface.transport_kind().label().to_string(),
            daita: resolved.iface.daita,
        }));

        // Tear the tunnel down on either a stop or a new-identity request; the two are told
        // apart afterward by re-reading `stop` / the identity generation.
        let teardown = {
            let stop = stop.clone();
            let ni = new_identity.clone();
            async move {
                tokio::select! {
                    _ = reconnect::stopped(stop) => {}
                    _ = reconnect::signalled(ni, id_gen) => {}
                }
            }
        };
        // Optional PQ-PSK rotation for this connection. The driver runs alongside the tunnel and
        // is cancelled when the tunnel ends; it needs the engine handle, so wrap `on_ready` to
        // publish it into a watch channel the driver reads.
        let rekey_ctx = req
            .rekey_interval
            .and_then(|_| build_rekey_context(&req, &resolved));
        let (handle_tx, handle_rx) =
            tokio::sync::watch::channel::<Option<EngineHandle<TunDevice>>>(None);
        let on_ready_attempt = {
            let outer = on_ready.clone();
            move |h: EngineHandle<TunDevice>| {
                let _ = handle_tx.send(Some(h.clone()));
                outer(h);
            }
        };
        let tunnel = host.run_tunnel(
            &resolved.iface,
            resolved.peers,
            kill_switch.then_some(req.control_plane_addrs.as_slice()),
            policy,
            teardown,
            on_ready_attempt,
        );
        let rekey = async {
            match (rekey_ctx, req.rekey_interval) {
                (Some(ctx), Some(interval)) => rekey_loop(ctx, handle_rx, interval).await,
                _ => std::future::pending().await,
            }
        };
        let device = keys::public_from_secret(&resolved.iface.private_key);
        let result = tokio::select! {
            r = tunnel => r,
            () = rekey => unreachable!("the rekey loop does not end"),
            () = keep_registered(
                &req.control_plane,
                &req.control_plane_addrs,
                &req.account,
                device,
                RENEW_INTERVAL,
            ) => unreachable!("the renewal loop does not end"),
        };
        let outcome = match result {
            Ok(outcome) => outcome,
            // A local fault (no default route, a busy interface, ...). The server is not the
            // cause, so do not avoid it.
            Err(e) => {
                attempt = attempt.saturating_add(1);
                let wait = reconnect::backoff(attempt, &policy);
                warn!(error = %format!("{e:#}"), ?wait, "tunnel setup failed; retrying");
                on_event(ConnEvent::Reconnecting { server, wait });
                if sleep_or_stop(wait, &mut stop).await {
                    break;
                }
                continue;
            }
        };

        match outcome {
            TunnelOutcome::Disconnected => {
                if *stop.borrow() {
                    on_event(ConnEvent::Stopped);
                    break;
                }
                // Not a stop: a new-identity request tore the tunnel down. Rotate the device
                // key, exclude the exit we just left, and loop to reconnect elsewhere.
                let gen = *new_identity.borrow();
                if gen == id_gen {
                    // No stop and no new generation — nothing to reconnect to; treat as stop.
                    on_event(ConnEvent::Stopped);
                    break;
                }
                id_gen = gen;
                let old_device = keys::public_from_secret(&resolved.iface.private_key);
                // Do not connect with the old key: the user asked for a new identity.
                let left = (!server.is_empty()).then_some(server.as_str());
                let excl = loop {
                    match rotate_identity(&req.key_file, left) {
                        Ok((_key, excl)) => break excl,
                        Err(e) => {
                            attempt = attempt.saturating_add(1);
                            let wait = reconnect::backoff(attempt, &policy);
                            warn!(error = %format!("{e:#}"), ?wait, "key rotation failed; retrying");
                            if sleep_or_stop(wait, &mut stop).await {
                                return Ok(());
                            }
                        }
                    }
                };
                tokio::select! {
                    _ = reconnect::stopped(stop.clone()) => {}
                    () = remove_device(&req, old_device) => {}
                }
                identity_exclude = excl.into_iter().next();
                attempt = 0;
                on_event(ConnEvent::NewIdentity);
            }
            TunnelOutcome::LinkDead { was_up } => {
                // With multihop, either server can be the cause. The exit is fixed, so a new
                // entry is the only change that can help.
                let now = std::time::Instant::now();
                let used = [Some(server.clone()), resolved.entry_id.clone()];
                failed.extend(used.into_iter().flatten().map(|id| (id, now)));
                // A session that was established and dropped retries promptly; one that never
                // connected backs off progressively (the endpoint may be blocked/down).
                attempt = if was_up { 1 } else { attempt.saturating_add(1) };
                let wait = reconnect::backoff(attempt, &policy);
                on_event(ConnEvent::Reconnecting { server, wait });
                if sleep_or_stop(wait, &mut stop).await {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Sleep for `wait`, or return early (`true`) if `stop` fires first.
async fn sleep_or_stop(wait: Duration, stop: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    if *stop.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(wait) => false,
        _ = reconnect::stopped(stop.clone()) => true,
    }
}

/// Load the device private key from `path`, or generate and persist one (0600).
pub fn load_or_create_key(path: &Path) -> Result<SecretKey> {
    if path.exists() {
        let text = secret_file::read_to_string(path)
            .with_context(|| format!("reading key file {}", path.display()))?;
        return text.trim().parse().context("parsing device key");
    }
    let key = keys::generate_secret();
    secret_file::write(path, key.to_base64().as_bytes())
        .with_context(|| format!("writing key file {}", path.display()))?;
    info!(path = %path.display(), "generated new device key");
    Ok(key)
}

/// Generate a fresh device key and **atomically** replace the key file (0600), returning the
/// new key. A crash never leaves a truncated key (see [`secret_file::write`]). Used by "new identity" to make each session cryptographically unlinkable from the last.
pub fn rotate_device_key(path: &Path) -> Result<SecretKey> {
    let key = keys::generate_secret();
    secret_file::write(path, key.to_base64().as_bytes())
        .with_context(|| format!("replacing key file {}", path.display()))?;
    info!(path = %path.display(), "rotated device key (new identity)");
    Ok(key)
}

/// Perform a "new identity": rotate the device key (see [`rotate_device_key`]) and return the
/// new key together with the exclude set that forces the *next* server selection onto a
/// different exit than `current_server`. Only the just-left server is excluded, so repeated
/// switches can't exhaust the pool. An observer of the tunnels cannot link the new key to the old
/// key. The control plane can: the two devices are in the same account.
pub fn rotate_identity(
    key_file: &Path,
    current_server: Option<&str>,
) -> Result<(SecretKey, Vec<String>)> {
    let key = rotate_device_key(key_file)?;
    let excludes = current_server
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default();
    Ok((key, excludes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxide_common::api::ServerConnection;

    #[test]
    fn resolve_registration_builds_full_tunnel_peer() {
        let device = keys::generate_secret();
        let server_pub = keys::public_from_secret(&keys::generate_secret());
        let reg = RegisterDeviceResponse {
            assigned_ip: "10.8.0.5/24".into(),
            server: ServerConnection {
                public_key: server_pub,
                endpoint: "203.0.113.7:51820".into(),
                tunnel_ip: "10.8.0.1".into(),
            },
            dns: Some("10.8.0.1".into()),
            obfuscation_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
            transport: Some("quic".into()),
            daita: true,
        };

        let (iface, peer) =
            resolve_registration(device, &reg, Some(1400), Some([9u8; 32])).unwrap();
        assert_eq!(peer.preshared_key, Some([9u8; 32]));
        assert_eq!(iface.address.to_string(), "10.8.0.5/24");
        assert_eq!(iface.mtu(), 1400);
        assert!(iface.obfuscation_key.is_some());
        // 2A-2: the control-plane transport choice flows into the interface config.
        assert_eq!(iface.transport_kind(), TransportKind::Quic);
        assert!(iface.daita);
        assert_eq!(peer.endpoint.unwrap().to_string(), "203.0.113.7:51820");
        assert!(peer
            .allowed_ips
            .iter()
            .any(|n| matches!(n, IpNet::V4(v) if v.prefix_len() == 0)));
    }

    #[test]
    fn a_registration_always_gives_a_resolver_inside_the_tunnel() {
        let resolve = |dns: Option<&str>| {
            let reg = RegisterDeviceResponse {
                assigned_ip: "10.8.0.5/24".into(),
                server: ServerConnection {
                    public_key: keys::public_from_secret(&keys::generate_secret()),
                    endpoint: "203.0.113.7:51820".into(),
                    tunnel_ip: "10.8.0.1".into(),
                },
                dns: dns.map(str::to_string),
                obfuscation_key: None,
                transport: None,
                daita: false,
            };
            resolve_registration(keys::generate_secret(), &reg, None, None)
                .map(|(iface, _)| iface.dns.unwrap().to_string())
        };
        assert_eq!(resolve(Some("10.8.0.53")).unwrap(), "10.8.0.53");
        assert_eq!(resolve(None).unwrap(), "10.8.0.1");
        // The endpoint is outside the tunnel.
        assert_eq!(resolve(Some("203.0.113.7")).unwrap(), "10.8.0.1");
        assert!(resolve(Some("resolver.example")).is_err());
    }

    #[test]
    fn kill_switch_permits_the_server_with_the_protocol_of_its_transport() {
        let server: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let cp: SocketAddr = "198.51.100.1:8080".parse().unwrap();
        for kind in [
            TransportKind::Plain,
            TransportKind::Obfs,
            TransportKind::Quic,
        ] {
            assert_eq!(
                permitted_endpoints(&[cp], Some((server, kind))),
                [PermittedEndpoint::udp(server), PermittedEndpoint::tcp(cp)]
            );
        }
        assert_eq!(
            permitted_endpoints(&[cp], Some((server, TransportKind::Mimic))),
            [PermittedEndpoint::tcp(server), PermittedEndpoint::tcp(cp)]
        );
        assert_eq!(
            permitted_endpoints(&[cp], None),
            [PermittedEndpoint::tcp(cp)]
        );
    }

    #[test]
    fn rekey_context_built_only_for_single_hop_pq() {
        let server_pub = keys::public_from_secret(&keys::generate_secret());
        let reg = RegisterDeviceResponse {
            assigned_ip: "10.8.0.5/24".into(),
            server: ServerConnection {
                public_key: server_pub,
                endpoint: "203.0.113.7:51820".into(),
                tunnel_ip: "10.8.0.1".into(),
            },
            dns: None,
            obfuscation_key: None,
            transport: None,
            daita: false,
        };
        let req = ConnectRequest {
            control_plane: "http://cp".into(),
            control_plane_addrs: Vec::new(),
            account: "1234 5678 9012 3456".into(),
            server: Some("us-1".into()),
            exit: None,
            entry: None,
            country: None,
            city: None,
            key_file: "device.key".into(),
            mtu: None,
            keep_system_dns: false,
            exclude: Vec::new(),
            measure_delay: true,
            rekey_interval: Some(Duration::from_secs(60)),
        };
        let pq_b64 = B64.encode([7u8; 32]);
        let resolved = |psk: Option<[u8; 32]>, server_id: Option<&str>, pq: Option<String>| {
            let (iface, peer) =
                resolve_registration(keys::generate_secret(), &reg, None, psk).unwrap();
            Resolved {
                iface,
                peers: vec![peer],
                server_id: server_id.map(str::to_string),
                entry_id: None,
                exit_id: None,
                pq_public_key: pq,
            }
        };

        // Single-hop + PQ (peer has a PSK) + server PQ key → a context.
        let ctx = build_rekey_context(
            &req,
            &resolved(Some([9u8; 32]), Some("us-1"), Some(pq_b64.clone())),
        )
        .expect("single-hop PQ should build a rekey context");
        assert_eq!(ctx.server_id, "us-1");
        assert_eq!(ctx.account, "1234567890123456"); // spaces stripped
        assert_eq!(ctx.server_pq_public_key, [7u8; 32]);
        assert_eq!(ctx.peer.preshared_key, Some([9u8; 32]));

        // No PSK (not post-quantum) → no rekey.
        assert!(
            build_rekey_context(&req, &resolved(None, Some("us-1"), Some(pq_b64.clone())))
                .is_none()
        );
        // No server PQ key → no rekey.
        assert!(
            build_rekey_context(&req, &resolved(Some([9u8; 32]), Some("us-1"), None)).is_none()
        );
        // Multihop (no single-hop server_id) → no rekey.
        assert!(
            build_rekey_context(&req, &resolved(Some([9u8; 32]), None, Some(pq_b64))).is_none()
        );
    }

    #[test]
    fn new_identity_rotates_key_and_excludes_prior_exit() {
        let dir = std::env::temp_dir().join(format!("oxide-newid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("device.key");

        // Start from a known device key.
        let original = load_or_create_key(&key_file).unwrap();
        let original_pub = keys::public_from_secret(&original);

        // New identity away from exit "us-3".
        let (new_key, exclude) = rotate_identity(&key_file, Some("us-3")).unwrap();
        let new_pub = keys::public_from_secret(&new_key);

        // Fresh key (unlinkable), persisted to the file, and the prior exit is excluded.
        assert_ne!(
            new_pub.to_base64(),
            original_pub.to_base64(),
            "key must change"
        );
        let on_disk = load_or_create_key(&key_file).unwrap();
        assert_eq!(
            keys::public_from_secret(&on_disk).to_base64(),
            new_pub.to_base64(),
            "rotated key must be the one persisted"
        );
        assert_eq!(exclude, vec!["us-3".to_string()]);

        // With no current server (never connected), the exclude set is empty.
        let (_k, empty) = rotate_identity(&key_file, None).unwrap();
        assert!(empty.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "rotated key file must be 0600");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
