//! Kill switch on Windows.
//!
//! **Scaffold.** The Linux backend builds an nftables `output` drop chain over netlink; the
//! Windows equivalent is the **Windows Filtering Platform** (WFP) — block-outbound filters with
//! permits for loopback, the tunnel interface, and the encrypted UDP to the server — or
//! `netsh advfirewall`. Not yet implemented: `enable` returns `ErrorKind::Unsupported` and
//! `disable` is a safe no-op. `TODO(windows)`.

use std::io;

use oxide_common::killswitch::PermittedEndpoint;

/// Arm the kill switch: block all outbound except loopback, the tunnel, and the given
/// endpoints. Not yet implemented on Windows (see module note).
pub fn enable(_tun_if: &str, _endpoints: &[PermittedEndpoint]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows kill switch: not yet implemented (TODO: WFP filters / netsh advfirewall)",
    ))
}

/// Remove the kill switch. A no-op since `enable` never installed anything — safe to call in
/// teardown paths unconditionally.
pub fn disable() -> io::Result<()> {
    Ok(())
}
