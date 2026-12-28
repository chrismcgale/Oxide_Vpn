//! Kill switch on macOS.
//!
//! **Scaffold.** The Linux backend builds an nftables `output` drop chain over netlink; the macOS
//! equivalent is **pf** (packet filter) — an anchor with a default-block-out policy plus passes
//! for loopback, the tunnel interface, and the encrypted UDP to the server, loaded via `pfctl`
//! or the `/dev/pf` ioctl API. That needs on-device verification, so `enable` returns
//! `ErrorKind::Unsupported` for now and `disable` is a safe no-op. `TODO(macos)`.

use std::io;

use oxide_common::killswitch::PermittedEndpoint;

/// Arm the kill switch: block all outbound except loopback, the tunnel, and the given
/// endpoints. Not yet implemented on macOS (see module note).
pub fn enable(_tun_if: &str, _endpoints: &[PermittedEndpoint]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "macOS kill switch: not yet implemented (TODO: pf anchor via pfctl)",
    ))
}

/// Remove the kill switch. A no-op since `enable` never installed anything — safe to call in
/// teardown paths unconditionally.
pub fn disable() -> io::Result<()> {
    Ok(())
}
