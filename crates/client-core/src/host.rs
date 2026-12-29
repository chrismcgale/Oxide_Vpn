//! The changes that a tunnel makes to the host, and how they are undone.
//!
//! [`HostState`] records each change *before* it is made. `run_tunnel` calls
//! [`HostState::restore`] on every return path, so an error in the middle of the setup leaves no
//! route or resolver change behind. The kill switch is not in this list: it must stay active when
//! a tunnel ends, so only a deliberate disconnect removes it (see [`release_kill_switch`]).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use ipnet::IpNet;
use oxide_common::killswitch::PermittedEndpoint;
use oxide_common::InterfaceConfig;
use oxide_net::{dns, killswitch, Netlink, TunDevice};
use oxide_wg_core::{EngineHandle, PeerParams};
use tracing::{debug, warn};

use crate::{ReconnectPolicy, TunnelOutcome, IFNAME};

/// The host changes of one tunnel.
#[derive(Default)]
pub(crate) struct HostState {
    pub dns: Option<dns::DnsGuard>,
    /// Split-exclude routes as `(destination, gateway, interface index)`.
    pub gateway_pins: Vec<(IpNet, IpAddr, u32)>,
    /// Split-include routes through the tunnel.
    pub tunnel_routes: Vec<IpNet>,
    /// The host route to the VPN server.
    pub endpoint_pin: Option<(IpAddr, IpAddr, u32)>,
    pub default_v4: bool,
    pub default_v6: bool,
    pub v6_blocked: bool,
}

impl HostState {
    /// Undo the recorded changes in reverse order. A failure does not stop the rest.
    pub async fn restore(self, nl: &Netlink, tun_idx: u32) {
        if let Some(guard) = self.dns {
            dns::restore(guard);
        }
        for (cidr, gw, dev_idx) in self.gateway_pins {
            let _ = nl.del_route_via(cidr, gw, dev_idx).await;
        }
        for cidr in self.tunnel_routes {
            let _ = nl.del_route_dev(cidr, tun_idx).await;
        }
        if self.default_v4 || self.default_v6 {
            nl.clear_default_via_dev(tun_idx, self.default_v6).await;
        }
        if self.v6_blocked {
            nl.unblock_v6_default().await;
        }
        if let Some((host, gw, dev_idx)) = self.endpoint_pin {
            let _ = nl.del_host_route_via(host, gw, dev_idx).await;
        }
    }
}

/// Undo what a crashed client left on the host: its routes and its DNS configuration. The kill
/// switch stays.
pub(crate) async fn recover(nl: &Netlink) -> Result<()> {
    nl.remove_own_routes()
        .await
        .context("removing old routes")?;
    dns::recover().context("restoring the DNS configuration")
}

/// Undo the changes of a crashed client before the first use of the network: with its DNS
/// configuration, a lookup of the control plane never succeeds. The kill switch stays. Does nothing
/// if a different client has the tunnel interface.
///
/// An error is not fatal, because `run_tunnel` does the same and reports it.
/// [`run_supervised`](crate::run_supervised) calls this function itself.
pub async fn recover_from_crash() {
    // Only one process can have the interface, so this also keeps a new client out until the end.
    let _lock = match TunDevice::create(IFNAME) {
        Ok(tun) => tun,
        Err(e) => {
            debug!(error = %e, "did not look for the changes of a crashed client");
            return;
        }
    };
    let result = async { recover(&Netlink::connect().context("opening netlink")?).await };
    if let Err(e) = result.await {
        warn!(error = %format!("{e:#}"), "could not undo the changes of a crashed client");
    }
}

/// Remove the kill switch, and the routes and DNS configuration that a crashed client can leave.
/// Call this only when the user disconnects: `run_tunnel` and `run_supervised` leave the kill switch active.
/// Idempotent.
pub async fn release_kill_switch() -> Result<()> {
    killswitch::disable().context("removing the kill switch")?;
    let nl = Netlink::connect().context("opening netlink")?;
    recover(&nl).await
}

/// The privileged operations of the supervisor. Tests replace this to run it without root.
pub(crate) trait Host {
    /// See [`recover_from_crash`].
    fn recover(&self) -> impl Future<Output = ()>;

    /// Activate the kill switch, or replace its rules, with these permitted endpoints.
    fn arm(&self, endpoints: &[PermittedEndpoint]) -> io::Result<()>;

    fn run_tunnel<Stop, Ready>(
        &self,
        iface: &InterfaceConfig,
        peers: Vec<PeerParams>,
        kill_switch: Option<&[SocketAddr]>,
        policy: ReconnectPolicy,
        stop: Stop,
        on_ready: Ready,
    ) -> impl Future<Output = Result<TunnelOutcome>>
    where
        Stop: Future<Output = ()>,
        Ready: FnOnce(EngineHandle<TunDevice>);
}

/// The real host.
pub(crate) struct SystemHost;

impl Host for SystemHost {
    fn recover(&self) -> impl Future<Output = ()> {
        recover_from_crash()
    }

    fn arm(&self, endpoints: &[PermittedEndpoint]) -> io::Result<()> {
        killswitch::enable(IFNAME, endpoints)
    }

    fn run_tunnel<Stop, Ready>(
        &self,
        iface: &InterfaceConfig,
        peers: Vec<PeerParams>,
        kill_switch: Option<&[SocketAddr]>,
        policy: ReconnectPolicy,
        stop: Stop,
        on_ready: Ready,
    ) -> impl Future<Output = Result<TunnelOutcome>>
    where
        Stop: Future<Output = ()>,
        Ready: FnOnce(EngineHandle<TunDevice>),
    {
        crate::run_tunnel(iface, peers, kill_switch, Some(policy), stop, on_ready)
    }
}
