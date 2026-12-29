//! DNS leak protection: point the system resolver at the tunnel's DNS while connected.
//!
//! Without this the OS keeps using the LAN/ISP resolver, so DNS queries leak outside the
//! tunnel (revealing every domain visited) even when all other traffic is routed through
//! the VPN. On modern Linux `/etc/resolv.conf` is usually a symlink managed by
//! **systemd-resolved**, which would clobber a direct rewrite — so we pick a backend:
//!
//!   * **systemd-resolved** (the common case): set the tunnel's DNS *on the interface* and a
//!     `~.` **routing domain** via `resolvectl`, so resolved sends *all* queries to the tunnel
//!     DNS (no leak to other links). Reverted per-interface with `resolvectl revert`.
//!   * **resolv.conf** (fallback, when resolved isn't running): rewrite `/etc/resolv.conf`
//!     directly and restore it on disconnect. The original is kept on disk
//!     (`/etc/resolv.conf.oxide-backup`), so that [`recover`] can restore it after a crash.
//!
//! The choice, the `resolvectl` argument vectors, and the file body are pure and unit-tested;
//! applying them (running `resolvectl` / writing the file) needs root and is netns/live-tested.
//!
//! Caveat: a NetworkManager deployment that manages DNS itself (without resolved) may still
//! reassert its own settings on a network change — a NM-D-Bus backend is a future refinement.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The first line of a file that we wrote.
const MARKER: &str = "# Managed by oxide-vpn while the tunnel is up.\n";

/// systemd-resolved's stub resolv.conf. Its presence means resolved is running and (almost
/// always) owns `/etc/resolv.conf`, so per-link `resolvectl` is the correct tool.
const RESOLVED_STUB: &str = "/run/systemd/resolve/stub-resolv.conf";

/// Which DNS management backend to drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBackend {
    SystemdResolved,
    ResolvConf,
}

/// Pure backend choice given whether systemd-resolved's stub is present.
pub fn choose_backend(resolved_stub_present: bool) -> DnsBackend {
    if resolved_stub_present {
        DnsBackend::SystemdResolved
    } else {
        DnsBackend::ResolvConf
    }
}

/// Detect the backend on this host.
pub fn detect_backend() -> DnsBackend {
    choose_backend(Path::new(RESOLVED_STUB).exists())
}

/// Render a `resolv.conf` body for the given nameservers.
pub fn build_resolv_conf(servers: &[IpAddr]) -> String {
    let mut s = String::from(MARKER);
    for ip in servers {
        s.push_str(&format!("nameserver {ip}\n"));
    }
    s
}

/// `resolvectl dns <iface> <ip>...` — set the interface's DNS servers.
pub fn resolvectl_dns_args(iface: &str, servers: &[IpAddr]) -> Vec<String> {
    let mut a = vec!["dns".to_string(), iface.to_string()];
    a.extend(servers.iter().map(|s| s.to_string()));
    a
}

/// `resolvectl domain <iface> ~.` — a **routing-only** default domain, so resolved routes
/// *every* query to this interface's DNS (this is what actually prevents leaks).
pub fn resolvectl_domain_args(iface: &str) -> Vec<String> {
    vec!["domain".to_string(), iface.to_string(), "~.".to_string()]
}

/// `resolvectl revert <iface>` — drop the per-interface DNS/domain settings.
pub fn resolvectl_revert_args(iface: &str) -> Vec<String> {
    vec!["revert".to_string(), iface.to_string()]
}

/// A restore token: either revert the interface (resolved) or rewrite the file (resolv.conf).
#[must_use = "hold the guard until disconnect, then call restore()"]
pub enum DnsGuard {
    Resolved { iface: String },
    ResolvConf { path: PathBuf },
}

/// Install `servers` as the resolver for the tunnel on `iface`, returning a guard that
/// restores the prior state. Picks the systemd-resolved or resolv.conf backend automatically.
/// If the resolved path fails (e.g. `resolvectl` errors, or the interface isn't visible to
/// resolved), it falls back to rewriting `/etc/resolv.conf` rather than failing the tunnel.
pub fn set_dns(iface: &str, servers: &[IpAddr]) -> io::Result<DnsGuard> {
    match detect_backend() {
        DnsBackend::SystemdResolved => match set_dns_resolved(iface, servers) {
            Ok(guard) => Ok(guard),
            Err(e) => {
                tracing::warn!(?e, "resolvectl failed; falling back to /etc/resolv.conf");
                set_dns_at(RESOLV_CONF, servers)
            }
        },
        DnsBackend::ResolvConf => set_dns_at(RESOLV_CONF, servers),
    }
}

/// Restore the resolver to its pre-connect state.
pub fn restore(guard: DnsGuard) {
    match guard {
        DnsGuard::Resolved { iface } => {
            let _ = run_resolvectl(&resolvectl_revert_args(&iface));
        }
        DnsGuard::ResolvConf { path } => {
            if let Err(e) = recover_at(&path) {
                tracing::warn!(path = %path.display(), error = %e, "could not restore the DNS configuration");
            }
        }
    }
}

/// Restore the resolver file that a crashed client left. Does nothing if there is none. The
/// systemd-resolved settings disappear with the interface.
pub fn recover() -> io::Result<()> {
    recover_at(Path::new(RESOLV_CONF))
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".oxide-backup");
    name.into()
}

fn recover_at(path: &Path) -> io::Result<()> {
    let backup = backup_path(path);
    let ours = std::fs::read(path).is_ok_and(|text| text.starts_with(MARKER.as_bytes()));
    if !ours {
        // A different program wrote the file after us, and its configuration is newer.
        return remove_if_present(&backup);
    }
    match std::fs::read(&backup) {
        // Write into the file and do not rename over it: it can be a symlink or a bind mount.
        Ok(original) => std::fs::write(path, original)?,
        // There was no file before.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return remove_if_present(path),
        Err(e) => return Err(e),
    }
    remove_if_present(&backup)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn set_dns_resolved(iface: &str, servers: &[IpAddr]) -> io::Result<DnsGuard> {
    run_resolvectl(&resolvectl_dns_args(iface, servers))?;
    run_resolvectl(&resolvectl_domain_args(iface))?;
    Ok(DnsGuard::Resolved {
        iface: iface.to_string(),
    })
}

fn run_resolvectl(args: &[String]) -> io::Result<()> {
    let status = Command::new("resolvectl").args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("resolvectl {args:?} failed")))
    }
}

/// Testable resolv.conf variant that operates on an arbitrary path.
pub fn set_dns_at(path: impl AsRef<Path>, servers: &[IpAddr]) -> io::Result<DnsGuard> {
    let path = path.as_ref();
    recover_at(path)?; // the original, not the file of a crashed client
    match std::fs::read(path) {
        Ok(original) => std::fs::write(backup_path(path), original)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::write(path, build_resolv_conf(servers))?;
    Ok(DnsGuard::ResolvConf {
        path: path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_nameservers() {
        let body = build_resolv_conf(&["10.8.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()]);
        assert!(body.contains("nameserver 10.8.0.1"));
        assert!(body.contains("nameserver 1.1.1.1"));
    }

    #[test]
    fn backend_choice() {
        assert_eq!(choose_backend(true), DnsBackend::SystemdResolved);
        assert_eq!(choose_backend(false), DnsBackend::ResolvConf);
    }

    #[test]
    fn resolvectl_args_are_well_formed() {
        let dns = resolvectl_dns_args(
            "oxide0",
            &["10.8.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()],
        );
        assert_eq!(dns, vec!["dns", "oxide0", "10.8.0.1", "1.1.1.1"]);
        // The `~.` routing domain is what forces ALL queries through the tunnel DNS.
        assert_eq!(
            resolvectl_domain_args("oxide0"),
            vec!["domain", "oxide0", "~."]
        );
        assert_eq!(resolvectl_revert_args("oxide0"), vec!["revert", "oxide0"]);
    }

    #[test]
    fn set_and_restore_roundtrip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("oxide-resolv-{}.conf", std::process::id()));
        std::fs::write(&path, b"nameserver 192.168.1.1\n").unwrap();

        let guard = set_dns_at(&path, &["10.8.0.1".parse().unwrap()]).unwrap();
        let during = std::fs::read_to_string(&path).unwrap();
        assert!(during.contains("nameserver 10.8.0.1"));
        assert!(!during.contains("192.168.1.1"));

        restore(guard);
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after, "nameserver 192.168.1.1\n");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_crash_does_not_lose_the_original_file() {
        let dir = std::env::temp_dir().join(format!("oxide-dns-crash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        let read = || std::fs::read_to_string(&path).unwrap();
        let tunnel = ["10.8.0.1".parse().unwrap()];
        std::fs::write(&path, "nameserver 192.168.1.1\n").unwrap();

        // Two runs that never restore, then one that does.
        std::mem::forget(set_dns_at(&path, &tunnel).unwrap());
        std::mem::forget(set_dns_at(&path, &tunnel).unwrap());
        restore(set_dns_at(&path, &tunnel).unwrap());
        assert_eq!(read(), "nameserver 192.168.1.1\n");

        // `unblock` after a crash.
        std::mem::forget(set_dns_at(&path, &tunnel).unwrap());
        recover_at(&path).unwrap();
        assert_eq!(read(), "nameserver 192.168.1.1\n");

        // A newer file from a different program stays.
        std::mem::forget(set_dns_at(&path, &tunnel).unwrap());
        std::fs::write(&path, "nameserver 192.168.7.1\n").unwrap();
        recover_at(&path).unwrap();
        assert_eq!(read(), "nameserver 192.168.7.1\n");
        assert!(!backup_path(&path).exists());

        // No file before the tunnel, so none after it.
        std::fs::remove_file(&path).unwrap();
        std::mem::forget(set_dns_at(&path, &tunnel).unwrap());
        recover_at(&path).unwrap();
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
