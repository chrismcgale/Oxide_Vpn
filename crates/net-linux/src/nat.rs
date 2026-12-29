//! Server-side NAT (masquerade) for full-tunnel internet egress, via nftables.
//!
//! We install a dedicated `inet oxide` table so teardown is a single
//! `nft delete table` and we never disturb the host's other firewall rules. The
//! postrouting rule masquerades tunnel traffic leaving the egress interface. The forward and
//! input chains isolate the clients: any person can make an account, so a client gets the
//! internet, but not the private networks of the server, its services, or the other clients.
//!
//! **2F note:** unlike the kill switch (ported to netlink via `rustables` — see
//! [`crate::killswitch`]), NAT still shells out to the `nft` binary. Its forward chain does
//! **MSS clamping** (`tcp option maxseg size set rt mtu`), an `exthdr`-mangle statement that
//! `rustables` 0.8 can't express (it has no `exthdr` expression). Dropping MSS clamping would
//! reopen the "ping works, curl hangs" PMTU black hole, so NAT keeps the shell-out until we
//! either adopt `nftnl`/libnftnl (a C dependency that *can* express exthdr) or `rustables`
//! grows the expression. NAT runs on servers, which already have `nft` present.

use std::io;

use ipnet::IpNet;

use crate::cmd::{apply_nft_ruleset, run};

const TABLE: &str = "oxide";

/// Destinations that are not on the internet. The link-local network has the metadata service of
/// most cloud providers.
const NOT_INTERNET_V4: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, \
    169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3";
const NOT_INTERNET_V6: &str = "::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, fc00::/7, \
    fe80::/10, ff00::/8";

/// What the clients can use in addition to the internet.
#[derive(Debug, Default, Clone)]
pub struct ClientAccess {
    /// Networks and addresses, also of the server itself.
    pub allow: Vec<IpNet>,
    /// The other clients of this server.
    pub client_to_client: bool,
}

/// The masquerade + forward ruleset for tunnel `tun_if` egressing via `egress`.
///
/// The forward chain also clamps TCP MSS to the path MTU on SYN packets. Without this,
/// a TCP connection through the tunnel negotiates an MSS for a 1500-byte path but the
/// tunnel MTU is smaller (1420, or lower under stealth), so large segments get dropped
/// and connections stall — the classic "ping works, curl hangs" PMTU black hole. `rt
/// mtu` adapts automatically to whatever the tunnel MTU is set to.
pub fn build_ruleset(tun_if: &str, egress: &str, access: &ClientAccess) -> String {
    let allow: String = access
        .allow
        .iter()
        .map(|net| {
            let family = if net.addr().is_ipv4() { "ip" } else { "ip6" };
            let net = net.trunc();
            format!("iifname \"{tun_if}\" {family} daddr {net} accept\n                ")
        })
        .collect();
    let between_clients = if access.client_to_client {
        "accept"
    } else {
        "drop"
    };
    format!(
        "table inet {TABLE} {{
            chain postrouting {{
                type nat hook postrouting priority srcnat; policy accept;
                oifname \"{egress}\" masquerade
            }}
            chain forward {{
                type filter hook forward priority filter; policy accept;
                tcp flags syn tcp option maxseg size set rt mtu
                iifname \"{tun_if}\" ct state established,related accept
                oifname \"{tun_if}\" ct state established,related accept
                iifname \"{tun_if}\" oifname \"{tun_if}\" {between_clients}
                {allow}iifname \"{tun_if}\" ip daddr {{ {NOT_INTERNET_V4} }} drop
                iifname \"{tun_if}\" ip6 daddr {{ {NOT_INTERNET_V6} }} drop
                iifname \"{tun_if}\" accept
                oifname \"{tun_if}\" drop
            }}
            chain input {{
                type filter hook input priority filter; policy accept;
                iifname \"{tun_if}\" ct state established,related accept
                iifname \"{tun_if}\" meta l4proto {{ icmp, ipv6-icmp }} accept
                iifname \"{tun_if}\" meta l4proto {{ tcp, udp }} th dport 53 accept
                {allow}iifname \"{tun_if}\" drop
            }}
        }}"
    )
}

/// Install the rules: tunnel `tun_if` traffic egresses via `egress`.
pub fn enable_masquerade(tun_if: &str, egress: &str, access: &ClientAccess) -> io::Result<()> {
    // Start clean in case a previous run left the table behind.
    let _ = disable_masquerade();
    apply_nft_ruleset(&build_ruleset(tun_if, egress, access))
}

/// Remove the `oxide` nftables table. Idempotent; ignores "no such table".
pub fn disable_masquerade() -> io::Result<()> {
    // Best-effort: deleting a non-existent table is not an error we care about.
    let _ = run("nft", &["delete", "table", "inet", TABLE]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_masquerades_and_clamps_mss() {
        let rs = build_ruleset("oxide0", "eth0", &ClientAccess::default());
        assert!(rs.contains("oifname \"eth0\" masquerade"));
        assert!(rs.contains("iifname \"oxide0\" accept"));
        // MSS clamp adapts to the route (tunnel) MTU.
        assert!(rs.contains("tcp flags syn tcp option maxseg size set rt mtu"));
    }
}
