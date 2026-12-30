//! Platform-selecting facade over the privileged OS network backend.
//!
//! `wg-core` is OS-agnostic (it talks to the TUN through the [`oxide_common::TunQueue`] trait);
//! everything that needs `CAP_NET_ADMIN` — the TUN device, interface addressing/routing, DNS
//! leak protection, the kill switch, the dual-stack UDP bind — lives in a per-OS crate. This
//! facade re-exports whichever backend matches the build target, so the client crates
//! (`client-core`, `oxide-agentd`, `oxide-client`) depend only on `oxide-net` and a new OS is a
//! new sibling crate wired in here, not an edit to every caller.
//!
//! The re-exported surface is the **client contract** every backend must provide. (Server-only
//! pieces — NAT masquerade, `sysctl` forwarding — stay in `oxide-net-linux`, which `oxide-serverd`
//! depends on directly; servers run on Linux.)

#[cfg(target_os = "linux")]
pub use oxide_net_linux::{
    bind_dual_stack, bring_up_interface, dns, dont_fragment, killswitch, netlink, path_mtu,
    shutdown_signal, Netlink, TunDevice,
};

/// The other backends do not measure the path, so the client keeps a safe tunnel MTU.
#[cfg(not(target_os = "linux"))]
pub fn path_mtu(_dest: std::net::SocketAddr) -> std::io::Result<u32> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(not(target_os = "linux"))]
pub fn dont_fragment(_sock: &std::net::UdpSocket) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "macos")]
pub use oxide_net_macos::{
    bind_dual_stack, bring_up_interface, dns, killswitch, netlink, shutdown_signal, Netlink,
    TunDevice,
};

#[cfg(target_os = "windows")]
pub use oxide_net_windows::{
    bind_dual_stack, bring_up_interface, dns, killswitch, netlink, shutdown_signal, Netlink,
    TunDevice,
};
