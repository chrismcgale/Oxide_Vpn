//! On-disk TOML configuration, modeled on `wg-quick`/`wg` semantics.
//!
//! One `Config` describes a local interface plus its peers. The same shape is used
//! by both the server daemon and the client; the differences (a server listens and
//! NATs, a client dials an endpoint and swings its default route) are expressed
//! through which fields are populated, not through separate types.
//!
//! Example server config:
//! ```toml
//! [interface]
//! private_key = "..."
//! address = "10.8.0.1/24"
//! listen_port = 51820
//! mtu = 1420
//!
//! [nat]
//! egress = "eth0"        # omit to auto-detect the default-route interface
//!
//! [[peer]]
//! public_key = "..."
//! allowed_ips = ["10.8.0.2/32"]
//! ```

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::keys::{PublicKey, SecretKey};

#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    pub interface: InterfaceConfig,

    /// Server-side NAT/masquerade for full-tunnel egress. Absent on clients.
    #[serde(default)]
    pub nat: Option<NatConfig>,

    /// If present, the server pulls its peer list from the control plane instead of
    /// (or in addition to) any static `[[peer]]` entries.
    #[serde(default)]
    pub control_plane: Option<ControlPlaneConfig>,

    /// Optional process hardening (server-side). Absent = no extra hardening.
    #[serde(default)]
    pub hardening: Option<HardeningConfig>,

    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerConfig>,
}

/// Server process-hardening switches.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub struct HardeningConfig {
    /// Install a seccomp filter (after setup, before the packet loop) that denies the usual
    /// calls that create or change a file. It is a deny list with known gaps, so it does not
    /// contain a compromised process. Read-only opens and sockets keep working. Pairs best with
    /// a fully static config, since it also forbids runtime file writes. See `oxide-seccomp`.
    #[serde(default)]
    pub no_disk_writes: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlPlaneConfig {
    /// Base URL of the control plane, e.g. `http://cp.example:8080`.
    pub url: String,
    /// This server's id as registered with the control plane.
    pub server_id: String,
    /// This server's auth token (from `oxide-control-plane add-server`).
    pub token: String,
    /// How often to re-fetch the peer list, in seconds.
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
}

fn default_poll_interval() -> u64 {
    15
}

/// Which wire transport the tunnel runs over. `plain` is standard WireGuard UDP; the rest
/// are stealth transports that all require an `obfuscation_key` shared by both ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    /// Standard WireGuard on the wire.
    #[default]
    Plain,
    /// ChaCha20 keystream obfuscation (anti-DPI), size-bucket padding.
    Obfs,
    /// QUIC-like headers over UDP with an authenticated first packet (and optional
    /// decoy-forwarding via `decoy_backend`). A QUIC parser can tell that it is not QUIC.
    Quic,
    /// TLS record format over TCP, for networks that block UDP. Not a real TLS session.
    Mimic,
}

impl TransportKind {
    /// Whether this transport carries the obfuscation layer (and so needs the shared key).
    pub fn is_stealth(&self) -> bool {
        !matches!(self, TransportKind::Plain)
    }

    /// The transport with this wire name (see [`Self::label`]).
    pub fn from_label(name: &str) -> Option<Self> {
        [Self::Plain, Self::Obfs, Self::Quic, Self::Mimic]
            .into_iter()
            .find(|kind| kind.label() == name)
    }

    /// Short wire-name label, e.g. for status display (`plain`|`obfs`|`quic`|`mimic`).
    pub fn label(&self) -> &'static str {
        match self {
            TransportKind::Plain => "plain",
            TransportKind::Obfs => "obfs",
            TransportKind::Quic => "quic",
            TransportKind::Mimic => "mimic",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InterfaceConfig {
    pub private_key: SecretKey,

    /// Tunnel address of this interface, with prefix (e.g. `10.8.0.1/24`).
    pub address: IpNet,

    /// Optional second tunnel address for dual-stack (typically an IPv6 prefix).
    #[serde(default)]
    pub address6: Option<IpNet>,

    /// UDP port to listen on. Required for the server; optional (ephemeral) for a client.
    #[serde(default)]
    pub listen_port: Option<u16>,

    /// Tunnel MTU. Defaults to 1420 (WireGuard's standard, leaving headroom under 1500).
    #[serde(default)]
    pub mtu: Option<u32>,

    /// DNS server to install while the tunnel is up (client-side). A full tunnel needs it, or
    /// [`Self::keep_system_dns`].
    #[serde(default)]
    pub dns: Option<IpAddr>,

    /// Permit a full tunnel with no `dns`. The system resolver is usually on the local network,
    /// so the DNS queries then go around the tunnel.
    #[serde(default)]
    pub keep_system_dns: bool,

    /// Stealth mode: a 32-byte pre-shared obfuscation key (base64). When set, all
    /// WireGuard datagrams are wrapped by the obfuscation layer so DPI can't fingerprint
    /// them. Client and server must share the same key. Reduces effective MTU — lower
    /// `mtu` (e.g. to 1380) when using it.
    #[serde(default)]
    pub obfuscation_key: Option<SecretKey>,

    /// Server-side post-quantum private key, as its base64 64-byte ML-KEM seed. When set,
    /// the server decapsulates each device's PQ ciphertext to derive that peer's PSK.
    /// Generate with `oxide-serverd pq-genkey`.
    #[serde(default)]
    pub pq_private_seed: Option<String>,

    /// Decoy-forwarding backend (`host:port`), server-side, for the QUIC-mimicry transport.
    /// When set, a datagram that fails the authenticated-Initial check is proxied to this
    /// backend instead of being dropped, so the port answers like an ordinary QUIC/HTTP-3
    /// server under active probing. Point it at a real co-hosted TLS/QUIC service for the
    /// strongest disguise. Applies when the QUIC-mimicry transport is in use.
    #[serde(default)]
    pub decoy_backend: Option<String>,

    /// Which wire transport to use. Defaults to `plain`, except that for backward
    /// compatibility an unset `transport` with an `obfuscation_key` present means `obfs`
    /// (use [`InterfaceConfig::transport_kind`] to resolve the effective kind).
    #[serde(default)]
    pub transport: TransportKind,

    /// Layer DAITA traffic-analysis defense (constant-rate cells + cover) on top of the
    /// stealth transport. Requires a stealth transport (any non-`plain`). On a client this
    /// shapes egress; on a server it frames replies and drops inbound cover.
    #[serde(default)]
    pub daita: bool,

    /// Use the **adaptive** DAITA pacer (Sprint 4A) for client egress instead of the fixed
    /// constant-rate slot: jittered inter-cell timing + an idle taper. Requires `daita = true`.
    /// Trades a little active/idle envelope leakage for much less idle bandwidth cost (see the
    /// `oxide_daita::pacer` docs). Client-only (a server just frames cells).
    #[serde(default)]
    pub daita_adaptive: bool,

    /// Split tunnelling (client-side): route **only** these CIDRs through the tunnel, on top
    /// of any specific `allowed_ips` the peer already implies. Ignored on a full-tunnel peer
    /// (a `0.0.0.0/0` peer already routes everything). Empty = derive routes from the peers'
    /// `allowed_ips` alone. See [`crate::config`] docs / `client-core::split`.
    #[serde(default)]
    pub split_include: Vec<IpNet>,

    /// Split tunnelling (client-side): route these CIDRs **around** the tunnel (pinned to the
    /// original default gateway), even under full-tunnel. Longest-prefix match makes a more
    /// specific exclude win over the tunnel default. Incompatible with the kill switch.
    #[serde(default)]
    pub split_exclude: Vec<IpNet>,
}

impl InterfaceConfig {
    pub const DEFAULT_MTU: u32 = 1420;

    /// The largest tunnel MTU that fits one DAITA cell: a full inner packet plus WireGuard's
    /// 32-byte data overhead (16 header + 16 AEAD tag; boringtun does not pad) must fit in
    /// `oxide_daita::max_payload(DEFAULT_CELL_SIZE)` = 1440 - 3 = 1437 bytes. A larger packet
    /// is dropped by the shaper, so with the old 1420 MTU every full-size TCP segment was
    /// lost and bulk TCP stalled. wg-core has a test that keeps this in step with the cell.
    pub const DAITA_MAX_MTU: u32 = 1405;

    /// The largest tunnel MTU that the engine can carry (`oxide_wg_core::MAX_MTU`).
    pub const MAX_MTU: u32 = 2016;
    /// The smallest IPv4 datagram that each host must accept.
    pub const MIN_MTU: u32 = 576;

    /// The largest tunnel MTU, up to [`Self::DEFAULT_MTU`], whose packets fit a link or path of
    /// `link_mtu`. The outer headers are IP (20 or 40 bytes), UDP (8) and WireGuard (32).
    pub fn mtu_for_link(link_mtu: u32, ipv6_underlay: bool) -> u32 {
        let overhead = if ipv6_underlay { 80 } else { 60 };
        link_mtu
            .saturating_sub(overhead)
            .clamp(Self::MIN_MTU, Self::DEFAULT_MTU)
    }

    /// The tunnel MTU: the configured value (default 1420), clamped to
    /// [`Self::DAITA_MAX_MTU`] when DAITA is on.
    pub fn mtu(&self) -> u32 {
        let mtu = self.mtu.unwrap_or(Self::DEFAULT_MTU);
        if self.daita {
            mtu.min(Self::DAITA_MAX_MTU)
        } else {
            mtu
        }
    }

    /// An error if the configured MTU is not usable. A larger packet than the engine's buffers
    /// is lost.
    pub fn check_mtu(&self) -> Result<()> {
        match self.mtu {
            Some(mtu) if !(Self::MIN_MTU..=Self::MAX_MTU).contains(&mtu) => {
                Err(Error::Config(format!(
                    "mtu = {mtu} is not from {} to {}",
                    Self::MIN_MTU,
                    Self::MAX_MTU
                )))
            }
            _ => Ok(()),
        }
    }

    /// The effective transport kind, applying the backward-compatible rule that a config
    /// which only sets `obfuscation_key` (and leaves `transport` at its `plain` default)
    /// means `obfs` — how stealth was selected before the `transport` field existed.
    pub fn transport_kind(&self) -> TransportKind {
        match self.transport {
            TransportKind::Plain if self.obfuscation_key.is_some() => TransportKind::Obfs,
            other => other,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NatConfig {
    /// Egress interface to masquerade through. If absent, the daemon auto-detects
    /// the interface owning the default route.
    #[serde(default)]
    pub egress: Option<String>,
    /// Networks that the clients can use in addition to the internet: private networks behind the
    /// server, or addresses of the server itself. By default a client can use only the internet
    /// and the DNS service of the server.
    #[serde(default)]
    pub allow: Vec<IpNet>,
    /// Let the clients of this server send packets to each other.
    #[serde(default)]
    pub client_to_client: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerConfig {
    pub public_key: PublicKey,

    #[serde(default)]
    pub preshared_key: Option<SecretKey>,

    /// Remote UDP endpoint to send to. Absent on a server peer (learned from the
    /// handshake source address, which also enables roaming).
    #[serde(default)]
    pub endpoint: Option<SocketAddr>,

    /// CIDRs this peer is allowed to send from and that we route to it.
    /// `0.0.0.0/0` on a client peer means full-tunnel.
    pub allowed_ips: Vec<IpNet>,

    /// Send a keepalive every N seconds to hold NAT state open (typically 25 on clients).
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
}

impl Config {
    pub fn from_toml_str(s: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let text = crate::secret_file::read_to_string(path.as_ref())?;
        Self::from_toml_str(&text)
    }

    fn validate(&self) -> Result<()> {
        if self.peers.is_empty() && self.control_plane.is_none() {
            return Err(Error::Config(
                "at least one [[peer]] or a [control_plane] section is required".into(),
            ));
        }
        for p in &self.peers {
            if p.allowed_ips.is_empty() {
                return Err(Error::Config(
                    "each peer needs at least one allowed_ips entry".into(),
                ));
            }
        }
        self.interface.check_mtu()?;
        if self.interface.daita && !self.interface.transport_kind().is_stealth() {
            return Err(Error::Config(
                "daita = true requires a stealth transport (set transport = \
                 \"obfs\"/\"quic\"/\"mimic\" and an obfuscation_key)"
                    .into(),
            ));
        }
        if self.interface.daita_adaptive && !self.interface.daita {
            return Err(Error::Config(
                "daita_adaptive = true requires daita = true".into(),
            ));
        }
        if self.interface.transport_kind().is_stealth() && self.interface.obfuscation_key.is_none()
        {
            return Err(Error::Config(
                "a stealth transport requires interface.obfuscation_key".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_mtu_that_the_engine_cannot_carry_is_an_error() {
        let load = |mtu: u32| {
            Config::from_toml_str(&format!(
                "[interface]
                 private_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"
                 address = \"10.8.0.2/24\"
                 mtu = {mtu}
                 [[peer]]
                 public_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"
                 allowed_ips = [\"10.8.0.1/32\"]"
            ))
        };
        assert!(load(InterfaceConfig::MAX_MTU).is_ok());
        assert!(load(InterfaceConfig::MAX_MTU + 1).is_err());
        assert!(load(InterfaceConfig::MIN_MTU - 1).is_err());
    }

    #[test]
    fn the_mtu_follows_the_link() {
        let mtu = InterfaceConfig::mtu_for_link;
        assert_eq!(mtu(1500, false), 1420);
        assert_eq!(mtu(1500, true), 1420);
        assert_eq!(mtu(1460, false), 1400, "a cloud network");
        assert_eq!(mtu(1460, true), 1380);
        assert_eq!(mtu(1492, false), 1420, "PPPoE");
        assert_eq!(mtu(9000, false), 1420, "no larger than the default");
        assert_eq!(mtu(100, false), InterfaceConfig::MIN_MTU);
    }

    #[test]
    fn daita_clamps_the_mtu_to_fit_a_cell() {
        let base = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.2/24"
            obfuscation_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            transport = "obfs"
            EXTRA
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.0/24"]
        "#;
        let mtu = |extra: &str| {
            Config::from_toml_str(&base.replace("EXTRA", extra))
                .unwrap()
                .interface
                .mtu()
        };
        assert_eq!(mtu(""), 1420, "no DAITA: default MTU");
        assert_eq!(mtu("daita = true"), InterfaceConfig::DAITA_MAX_MTU);
        assert_eq!(mtu("daita = true\nmtu = 1280"), 1280, "a lower MTU is kept");
        assert_eq!(
            mtu("daita = true\nmtu = 1500"),
            InterfaceConfig::DAITA_MAX_MTU
        );
    }

    #[test]
    fn parses_server_config() {
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            listen_port = 51820

            [nat]
            egress = "eth0"

            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.interface.listen_port, Some(51820));
        assert_eq!(cfg.interface.mtu(), 1420);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.nat.unwrap().egress.as_deref(), Some("eth0"));
    }

    #[test]
    fn split_tunnel_fields_parse_and_default_empty() {
        // Absent => empty (back-compat: existing configs are unaffected).
        let bare = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.2/24"
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.0/24"]
        "#;
        let cfg = Config::from_toml_str(bare).unwrap();
        assert!(cfg.interface.split_include.is_empty());
        assert!(cfg.interface.split_exclude.is_empty());

        // Present => parsed as CIDRs.
        let split = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.2/24"
            split_include = ["172.16.0.0/16"]
            split_exclude = ["1.2.3.0/24", "10.60.0.0/24"]
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["0.0.0.0/0"]
        "#;
        let cfg = Config::from_toml_str(split).unwrap();
        assert_eq!(
            cfg.interface.split_include,
            vec!["172.16.0.0/16".parse().unwrap()]
        );
        assert_eq!(cfg.interface.split_exclude.len(), 2);
    }

    #[test]
    fn transport_kind_backcompat_and_explicit() {
        // No transport field + no key = plain.
        let plain = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        assert_eq!(
            Config::from_toml_str(plain)
                .unwrap()
                .interface
                .transport_kind(),
            TransportKind::Plain
        );

        // Back-compat: an obfuscation_key with no transport field still means obfs.
        let legacy_obfs = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            obfuscation_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        assert_eq!(
            Config::from_toml_str(legacy_obfs)
                .unwrap()
                .interface
                .transport_kind(),
            TransportKind::Obfs
        );

        // Explicit quic + daita.
        let quic = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            transport = "quic"
            daita = true
            obfuscation_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            decoy_backend = "127.0.0.1:443"
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        let cfg = Config::from_toml_str(quic).unwrap();
        assert_eq!(cfg.interface.transport_kind(), TransportKind::Quic);
        assert!(cfg.interface.daita);
        assert_eq!(
            cfg.interface.decoy_backend.as_deref(),
            Some("127.0.0.1:443")
        );
    }

    #[test]
    fn daita_without_stealth_is_rejected() {
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            daita = true
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn daita_adaptive_requires_daita() {
        // adaptive pacing on, but daita off → rejected.
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            transport = "obfs"
            obfuscation_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            daita_adaptive = true
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        assert!(Config::from_toml_str(toml).is_err());

        // daita + adaptive + stealth → accepted, and the flag parses through.
        let ok = toml.replace(
            "daita_adaptive = true",
            "daita = true\ndaita_adaptive = true",
        );
        let cfg = Config::from_toml_str(&ok).expect("daita + adaptive + stealth is valid");
        assert!(cfg.interface.daita_adaptive);
    }

    #[test]
    fn stealth_transport_without_key_is_rejected() {
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
            transport = "quic"
            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["10.8.0.2/32"]
        "#;
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn parses_dual_stack_address6() {
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.2/24"
            address6 = "fd00::2/64"

            [[peer]]
            public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            allowed_ips = ["0.0.0.0/0", "::/0"]
        "#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.interface.address6.unwrap().to_string(), "fd00::2/64");
        assert_eq!(cfg.peers[0].allowed_ips.len(), 2);
    }

    #[test]
    fn rejects_no_peers() {
        let toml = r#"
            [interface]
            private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            address = "10.8.0.1/24"
        "#;
        assert!(Config::from_toml_str(toml).is_err());
    }
}
