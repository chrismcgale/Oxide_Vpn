//! The part of the kill-switch policy that all OS backends share.

use std::net::SocketAddr;

/// The transport protocol of a permitted endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4 {
    Tcp,
    Udp,
}

/// A remote address and port that stays reachable outside the tunnel while the kill switch is
/// active: the VPN server, or the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermittedEndpoint {
    pub addr: SocketAddr,
    pub proto: L4,
}

impl PermittedEndpoint {
    pub fn tcp(addr: SocketAddr) -> Self {
        PermittedEndpoint {
            addr,
            proto: L4::Tcp,
        }
    }

    pub fn udp(addr: SocketAddr) -> Self {
        PermittedEndpoint {
            addr,
            proto: L4::Udp,
        }
    }
}
